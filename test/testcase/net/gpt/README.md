## Publication

```text
hotplace source tree
Edition 2 · Revision 1150
Source Basis Revision: 1150
Documented with GPT-6
— HTTP framing, request/response semantics, client/server connection, and Net transport testcase scenarios
```

# HTTP GPT Testcases

## 1. What

`test/testcase/net/testcase_gpt.cpp` is the dispatcher registered by the network testcase group. It calls thirteen independently named groups in increasing integration scope:

- `framing/testcase_gpt_http_framing.cpp` — 53 HTTP/1.x protocol-framing scenarios and six `network_stream` integration cases.
- `framing/testcase_gpt_http_header_folding.cpp` — thirty-four HTTP/1.x continuation-line scenarios: twelve request-parser, twelve response-parser, and ten framing-boundary checks.
- `testcase_gpt_http_authentication.cpp` — six isolated HTTP/1.1 Basic, Digest, and Bearer scheme-token scenarios: mixed-case provider dispatch, default Bearer lookup, exact credential matching, and rejection of a longer scheme token.
- `testcase_gpt_http_bearer_syntax.cpp` — sixteen isolated RFC 6750 Bearer credential syntax and challenge scenarios: valid b64token alphabet/padding, malformed-token rejection before resolver dispatch, missing/unknown-token challenges, repeated Authorization fields, and application-supplied insufficient-scope responses, and mixed-scheme challenge preservation.
- `testcase_gpt_http_digest_uri.cpp` — four independent HTTP/1.1 Digest scenarios: matching request-target, missing URI, mismatched path, and mismatched query.
- `testcase_gpt_http_digest_directives.cpp` — fourteen independent Digest directive scenarios: valid qop parameters, missing/empty cnonce, missing/malformed nonce-count, -sess cnonce requirements when qop is omitted, and the RFC 2069 no-qop challenge boundary.
- `testcase_gpt_http_oauth_authorization_code.cpp` — six isolated OAuth 2.0 authorization-code storage scenarios: exact client/redirect binding, cross-client and redirect mismatch rejection, single-use redemption, expiry, unknown code, and rejection of unbound legacy codes.
- `testcase_gpt_http_oauth_token_response.cpp` — three isolated successful OAuth token-response scenarios for Authorization Code, Password, and Client Credentials grants: required fields, `Bearer` token type, `expires_in`, cache headers, and grant-specific `refresh_token` presence.
- `framing/testcase_gpt_http_response.cpp` — seventeen direct `http_response::open()` body-decoding scenarios.
- `testcase_gpt_http2_message.cpp` — ten HTTP/2 server-session request-assembly scenarios for Content-Length accounting, DATA padding, stream-scoped rejection, and distinct trailer fields.
- `connection/testcase_gpt_http_connection.cpp` — fourteen live HTTP-server request/response, Basic-authentication, Expect, and connection-retirement scenarios.
- `testcase_gpt_http_client.cpp` — eight independent synchronous-client loopback scenarios: URL endpoint selection, fragment-free request-target construction, interim-response skipping, incomplete short-read continuation, keep-alive reuse, explicit reconnect, the 101 boundary, and close-delimited completion.
- `testcase_gpt_net_transport.cpp` — two Net transport shutdown scenarios using Trial TLS/DTLS plus one generic `network_session` partial stream-send check.

The split follows the API boundary tested by each source file: `http_protocol::read_stream()` wire-boundary parsing, `http_request::open_h1()` / `http_response::open()` request/response field semantics, authentication provider/resolver scheme dispatch, OAuth authorization-code storage/redemption and successful token-response serialization, `http_response::open()` body decoding, HTTP/2 server-session request assembly, live HTTP-server behavior, synchronous HTTP client request/response handling, and direct Net transport/session behavior. Each scenario owns fresh state; the dispatcher shares only the test runner, not protocol or network fixtures. Net transport/session checks are not named as HTTP parser or HTTP-server tests.

These are focused regressions for HTTP/1.x framing and authentication dispatch, OAuth authorization-code binding/single-use storage and successful token-response schema, selected HTTP/2 inbound request assembly, and shared Net lifecycle boundaries. They are not a general HTTP/2 or HTTP/3 conformance/interoperability suite.

## 2. How

### 2.1 Dispatch and ownership

```text
test/testcase/net/sample.cpp
        |
        v
testcase_gpt()
        |
        +--> testcase_gpt_http_framing()
        |       53 direct protocol-framing scenarios
        |       + 6 network_stream integration scenarios
        |
        +--> testcase_gpt_http_header_folding()
        |       24 request/response semantic scenarios
        |       + 10 framing-boundary scenarios
        |
        +--> testcase_gpt_http_authentication()
        |       6 independent Basic/Digest/Bearer scheme-token scenarios
        |
        +--> testcase_gpt_http_bearer_syntax()
        |       Bearer b64token syntax and challenge-policy scenarios
        |
        +--> testcase_gpt_http_digest_uri()
        |       4 independent Digest request-target binding scenarios
        |
        +--> testcase_gpt_http_digest_directives()
        |       14 independent cnonce / nonce-count directive scenarios
        |
        +--> testcase_gpt_http_oauth_authorization_code()
        |       6 isolated code-binding, expiry, and single-use storage scenarios
        |
        +--> testcase_gpt_http_response()
        |       17 response-body semantic scenarios
        |
        +--> testcase_gpt_http2_message()
        |       10 HTTP/2 request body/trailer assembly scenarios
        |
        +--> testcase_gpt_http_connection()
        |       14 live HTTP-server scenarios
        |
        +--> testcase_gpt_http_client()
        |       8 isolated URL, request-target, response-sequencing, and connection-lifecycle scenarios
        |
        +--> testcase_gpt_net_transport()
                2 transport shutdown + 1 partial-send scenario
```

The dispatcher is intentionally small. It defines group order, not shared fixture state. Each scenario creates its own parser/stream, Digest provider/resolver/session/request/response, OAuth credential store, or server/adapter/client/context and its own callback state. The groups run sequentially, but a prior case's parser state, decoded body, buffered input, callback counter, listener, or session is not reused as the next case's test input. Response-body tests have their own source file so response semantic assertions cannot be mistaken for wire-parser assertions.

The network CMake source/header globs include `gpt/*.cpp` and `gpt/*.hpp`, plus the explicit `framing/` and `connection/` subdirectories. The HTTP/2 message-assembly and HTTP client groups are kept at the `gpt/` root so both are included by the existing glob without a build-system change.

### 2.2 HTTP framing scenarios — simple to complex

Every parser scenario calls `test_gpt_http_framing_stream()`. That helper constructs a fresh `http_protocol` and `basic_stream`, supplies exactly one scenario's bytes, and independently checks:

1. `read_stream()` API return code;
2. resulting `protocol_state_t` (`complete`, `data`, or `forged`);
3. byte count attributed to the current message.

A successful API return is not the same as message acceptance: `data` means the message is incomplete, while `forged` means the parser classified it as malformed.

| Study order | Cases | Scenario focus | What to learn |
|---|---:|---|---|
| 1. Basic framing | 1–5 | Case-insensitive Content-Length; incomplete/empty chunked body; malformed chunk-data terminator; overflowing chunk size | Learn fixed-length versus chunked boundaries and reject invalid chunk-data framing before dispatch. |
| 2. Field-value syntax | 6–7 | Control octets in an ordinary header value and a chunk trailer value | HTTP field values allow SP, HTAB, visible ASCII, and obs-text; other control octets are rejected. |
| 3. Chunk termination | 8–11 | Complete multi-chunk body, chunk extensions/trailers, and incomplete trailer block | The final zero-sized chunk and trailer terminator are part of the framed message; multiple chunks concatenate in order. |
| 4. Request and length edges | 12–14 | Unframed GET; incomplete Content-Length body; conflicting repeated Content-Length | A request without framing ends at the header boundary; fixed-length truncation is incomplete; conflicting lengths are ambiguous. |
| 5. Invalid coding/framing syntax | 15–22 | Non-final or unsupported coding; whitespace before field colon; duplicate/parameterized chunked; malformed extension/trailer; leading whitespace in chunk size | Identify syntax and ordering errors that must not be accepted as a valid message boundary. |
| 6. Pipeline boundary | 23 | Two concatenated requests passed to the parser | The parser reports the first message size; this alone does not prove stream-level preservation. |
| 7. Parameter grammar | 24–31 | Quoted chunk extensions, transfer-coding parameters, quoted commas, missing names/values, empty list members, unterminated quotes | Distinguish valid token/quoted-string grammar from malformed parameter lists. |
| 8. Repeated fields | 32–36 | Transfer-Encoding field order; equivalent repeated/comma-list Content-Length; conflicting list values | Preserve coding order and accept only unambiguous equivalent lengths. |
| 9. Parser role and response precedence | 37–45 | Request TE+CL versus response TE+CL; 204, 304, 1xx, ordinary responses, HEAD, and successful/unsuccessful CONNECT | The parser's message role controls TE+CL retirement, while the originating method and status determine whether a response ends at the header. |
| 10. Expect parser decisions | 46–53 | Expect without a framed body; Content-Length zero; complete fixed/chunked body already buffered; incomplete fixed/chunked body; unsupported expectation; HTTP/1.0 use | Distinguish when an interim response is unnecessary, required, or replaced by 417. |
| 11. Stream integration | Six separate cases | Three Expect timing/state cases, control-output buffer failure, chunked pipeline preservation, and TE+CL close-after-write | Follow the header/body state transition first, then error propagation and pipelined-message boundaries. |

The seven response parser scenarios (39–45) use a fresh response-role `http_protocol` for each vector. They distinguish the originating request method from the response status: HEAD and successful 2xx CONNECT are bodyless because of the request method/status combination, while 1xx / 204 / 304 are bodyless because of the status. A non-2xx CONNECT response retains ordinary response-body framing. The ordinary 200 control case confirms that a normal Content-Length response still waits for its declared bytes. The two `network_stream` integration cases then run after all 45 direct parser vectors.

### 2.3 HTTP/1.x request and response header field semantics — legacy continuation-line unfolding

This group contains thirty-four scenarios: twenty-four direct semantic-parser cases (twelve call `http_request::open()` and twelve call `http_response::open()`) plus ten `http_protocol::read_stream()` framing-boundary cases. Each case constructs a fresh request or response object and its own serialized input; no parsed header or message state is shared with another case.

The request source path is `http_request::open()` → `http_request::open_h1()`; the response source path is `http_response::open()`. The framing parser first unfolds the field representation used for Content-Length / Transfer-Encoding boundary decisions; after it identifies the complete message boundary, the semantic parser interprets the start line, fields, and body. A physical header line beginning with SP or HT is therefore not a new field name in this legacy profile: it continues the immediately preceding field occurrence.

RFC 2616 §2.2 defines linear whitespace (LWS) as CRLF followed by one or more SP/HT octets. The legacy unfolding operation replaces that sequence with one SP. Repeated occurrences of the same field name remain distinct because `http_header::append()` preserves field-line occurrences; a continuation is attached to the immediately preceding occurrence, not combined with an earlier same-name field.

```text
wire header lines
      |
      v
http_request::open_h1() / http_response::open()
      |
      +--> ordinary field line
      |       -> keep as pending field occurrence
      |
      +--> next line begins SP / HT
      |       -> require a preceding field
      |       -> replace CRLF + leading SP/HT with one SP
      |       -> append remaining line bytes to pending value
      |
      +--> next ordinary field line
      |       -> flush preceding field occurrence
      |       -> begin a new occurrence
      |
      +--> empty line
              -> flush last field
              -> body begins after header boundary
```

| Study order | Scenario | Expected observation |
|---|---|---|
| 1 | Ordinary field value | Value remains unchanged. |
| 2 | SP continuation | Previous value and continuation are joined with one SP. |
| 3 | HT continuation | HT-leading continuation is joined with one SP. |
| 4 | Multiple mixed SP/HT continuations | Each physical continuation contributes exactly one SP. |
| 5 | Repeated field name followed by continuation | Only the most recent occurrence is extended; earlier occurrence order is preserved. |
| 6 | Orphan SP continuation | Rejected with `bad_data`. |
| 7 | Orphan HT continuation | Rejected with `bad_data`. |
| 8 | Malformed non-continuation field line | Rejected; it cannot silently become the predecessor for a later continuation. |
| 9 | Folded field followed by Content-Length body | Header value ends at the header terminator; body bytes remain separate. |
| 10 | Folded Transfer-Encoding value | The continuation completes the `chunked` value; a non-empty chunked `DATA` body is decoded to the application body `DATA`. |

When the initial field value is empty (for example, `Transfer-Encoding:`), the first continuation supplies the value without an additional leading SP. If the pending value is non-empty, a continuation is joined with exactly one SP.
| 11 | Trailing OWS before a continuation | Trailing SP/HT before CRLF and leading SP/HT on the continuation collapse to exactly one SP. |
| 12 | HTTP/1.0 request/response message | The legacy HTTP/1.0 request and response parsers apply the same continuation unfolding rule. |

The same twelve-case matrix is applied independently to response headers through `http_response::open()`: ordinary values, SP continuation, HT continuation, multiple mixed continuations, continuation after a repeated field occurrence, orphan SP, orphan HT, malformed field-line rejection, and preservation of the response body boundary. The response parser uses its own pending field occurrence and flushes it before content decoding. This prevents a request-only regression from being mistaken for complete HTTP/1.x header-field coverage.



The ten additional framing-boundary cases exercise the same unfolded field representation before the message boundary is selected:

| Scenario | Expected observation |
|---|---|
| Request with a folded ordinary field and Content-Length | Framing accepts the field and reports the complete request byte count. |
| Response with a folded ordinary field and Content-Length | Framing accepts the field and reports the complete response byte count. |
| Request with a folded Content-Length that unfolds to an invalid decimal value | Framing reports `forged`; it does not accept a boundary based on only the first physical line. |
| Response with a folded Content-Length that unfolds to an invalid decimal value | Framing reports `forged`; it does not accept a boundary based on only the first physical line. |
| Request with a folded Content-Length value that unfolds to `4` | Framing parses the unfolded decimal and reports the complete request boundary. |
| Response with a folded Content-Length value that unfolds to `4` | Framing parses the unfolded decimal and reports the complete response boundary. |
| Request with a folded Transfer-Encoding value (`Transfer-Encoding:` followed by a continuation containing `chunked`) | Framing unfolds the field before parsing the chunked body and reports the complete message boundary. |
| Response with a folded Transfer-Encoding value (`Transfer-Encoding:` followed by a continuation containing `chunked`) | Framing unfolds the field before parsing the chunked body and reports the complete message boundary. |
| Request with an orphan continuation line | Framing reports `forged` before assigning a message boundary. |
| Response with an orphan continuation line | Framing reports `forged` before assigning a message boundary. |

This is important because the framing parser must interpret the same unfolded Content-Length / Transfer-Encoding values as the later semantic request/response parser. Otherwise the two layers could disagree about the message boundary.

This is the legacy RFC 1945/2068/2616 compatibility behavior being addressed by the finding. It also chooses a handling path permitted by RFC 9112 §5.2: a server may replace obs-fold in a request with one or more SP octets; a proxy/gateway may do the same for a response; and a user agent must replace obs-fold in a response. These parsers normalize each continuation to one SP. They do not implement the alternative role-specific 400 rejection / 502 discard paths, and this focused test group does not claim blanket RFC 9112 conformance outside the folding behavior covered here.

### 2.3.1 HTTP/1.1 Digest URI binding — Authorization target versus request-line target

The Digest `uri` directive is not trusted as an independent resource selector. RFC 7616 §3.4.6 requires the authenticating server to assure that the resource named by the directive is the same resource as the one in the Request-Line. In this HTTP request-target profile, the provider compares the directive with the URI retained by `http_request` before calculating A2.

```text
HTTP/1.1 request line                    Authorization: Digest
  GET /digest/item?mode=study                 uri="/digest/item?mode=study"
            |                                           |
            v                                           v
  http_request::get_http_uri()                parsed Digest parameters
            |                                           |
            +------------------- compare ---------------+
                                |
                   +------------+------------+
                   |                         |
                 match                    mismatch
                   |                         |
                   v                         v
             calculate A2              reject authentication
             verify response           before digest acceptance
```

| Study order | Independent scenario | Expected observation |
|---|---|---|
| 1. Positive baseline | Digest `uri` exactly matches the request path and query | A correctly calculated SHA-256 / `qop=auth` response authenticates. |
| 2. Required value | Digest `uri` directive is omitted | Authentication is rejected. |
| 3. Path boundary | Digest `uri` names another path | A valid response for that other path is rejected for the actual request. |
| 4. Query boundary | Digest `uri` has a different query value | A valid response for the other query target is rejected. |

Every case constructs a fresh dummy TCP socket, session, provider, credential resolver, request, response, nonce and opaque value. The tests exercise the provider/resolver path without opening a live socket; they do not claim proxy absolute-form normalization or the RFC's SHOULD-level 400 response behavior.

### 2.3.2 HTTP/1.1 Digest cnonce and nonce-count directive validation

Digest request parameters must be validated before the resolver looks up a user's password. When the Authorization request selects `qop=auth` or `qop=auth-int`, both `cnonce` and `nc` are required. The nonce-count is exactly eight hexadecimal digits. A missing or malformed directive must not be converted into an empty string and fed into the response-digest calculation.

The compatibility branch is deliberately separate. When the challenge omits qop-options, the RFC 2069 response-digest form also omits `qop`, `cnonce` and `nc`. If the challenge advertises qop-options but a request omits qop, the no-qop response formula remains distinct; a `-sess` algorithm still needs cnonce for A1. Nonce-count monotonicity/replay tracking is a separate security policy and is not asserted by these syntax tests.

```text
Authorization: Digest parameters
             |
             v
        qop present?
          /     \
        yes      no
         |        |
         v        v
  require cnonce  challenge advertised
  require nc      qop-options?
  nc = 8 hex       /      \
                 yes      no
                  |        |
                  v        v
          legacy no-qop   RFC 2069
          response form   compatibility
          -sess needs     forbid cnonce/nc
          cnonce
                  |
                  v
          credential lookup
                  |
                  v
           Digest response check
```

| Study order | Independent scenario | Expected observation |
|---|---|---|
| 1. Positive baseline | `qop=auth` with non-empty cnonce and eight-digit hexadecimal nc | The correctly calculated response authenticates. |
| 2. Missing required value | qop with no cnonce directive | Authentication is rejected before credential lookup/hash acceptance. |
| 3. Empty required value | qop with `cnonce=""` | Authentication is rejected. |
| 4. Character boundary | qop with a non-ASCII cnonce byte | Authentication is rejected; cnonce is printable ASCII. |
| 5. Missing required value | qop with no nc directive | Authentication is rejected. |
| 6. Empty required value | qop with an explicitly empty nc directive | Authentication is rejected. |
| 7. Length boundary | qop with a seven-character nc | Authentication is rejected. |
| 8. Character boundary | qop with a non-hexadecimal nc character | Authentication is rejected. |
| 9. Session algorithm | no qop in the request, qop-options advertised, `SHA-256-sess`, and cnonce present | Authentication succeeds; cnonce participates in A1. |
| 10. Session algorithm boundary | same request with cnonce omitted | Authentication is rejected. |
| 11. Compatibility baseline | challenge omits qop-options; MD5 no-qop response with no cnonce/nc | The RFC 2069 response-digest form remains accepted. |
| 12. Forbidden combination | challenge omits qop-options but cnonce/nc are supplied | Authentication is rejected rather than silently ignoring the directives. |
| 13. Empty forbidden value | no-qop challenge with an explicitly empty cnonce directive | Authentication is rejected; presence is distinct from absence. |
| 14. Empty forbidden value | no-qop challenge with an explicitly empty nc directive | Authentication is rejected; presence is distinct from absence. |

Each scenario owns a fresh dummy socket, session, provider, resolver/credential container, request and response. The response digest is calculated using the exact parameters sent by that scenario, so a negative test would authenticate under the previous permissive behavior if the provider did not reject its malformed directive set. These are provider/resolver unit-level scenarios; they do not implement nonce-count replay state or claim a live-client interoperability result.

### 2.3.3 HTTP authentication scheme tokens — case-insensitive provider dispatch

HTTP authentication scheme names are case-insensitive. The provider must compare the complete scheme token without changing the credential bytes that follow it. This group exercises the Basic, Digest, and Bearer provider/resolver boundary directly; it does not open a network listener.

```text
Authorization field
        |
        v
extract the first scheme token
        |
        v
ASCII case-insensitive, whole-token comparison
        |
        +--> Basic ----> Basic resolver
        |
        +--> Digest ---> Digest resolver
        |
        +--> Bearer ---> Bearer resolver
                         |
                         +--> configured resolver
                         |
                         +--> default credential lookup
                              exact token value
```

| Study order | Independent scenario | Expected observation |
|---|---|---|
| 1. Basic baseline | Mixed-case `bAsIc` scheme | Basic provider accepts the scheme token and invokes its configured resolver. |
| 2. Digest baseline | Mixed-case `dIgEsT` scheme | Digest provider accepts the scheme token and invokes its configured resolver. |
| 3. Bearer baseline | Mixed-case `bEaReR` scheme | Bearer provider accepts the scheme token and invokes its configured resolver. |
| 4. Default Bearer path | Mixed-case scheme with the configured token | The default resolver extracts and verifies the exact stored credential. |
| 5. Credential boundary | Mixed-case scheme with a differently cased token value | Authentication fails; case folding applies to the scheme, not the credential. |
| 6. Whole-token boundary | `BearerExtra` followed by a token | The longer scheme token is rejected and the Bearer resolver is not invoked. |

Each scenario creates a fresh dummy TCP socket, session, provider, resolver, request, and response. No request, callback flag, credential store, or session state is reused by a later scenario. The six cases are dispatched before the more specific Digest request-target binding cases.

### 2.3.4 HTTP Bearer credential syntax and challenge policy

RFC 6750 §2.1 defines the Authorization credential as `Bearer` followed by one or more SP octets and a `b64token`. The token has one or more characters from the permitted alphabet, followed only by optional `=` padding. The provider validates the complete field value before invoking either the application resolver callback or the default credential lookup.

```text
Authorization field
        |
        v
exactly one Authorization field occurrence
        |
        v
complete scheme token == Bearer (ASCII case-insensitive)
        |
        v
one or more SP octets
        |
        v
b64token
  +--> one or more ALPHA / DIGIT / - . _ ~ + /
  +--> optional trailing "=" padding only
        |
        +--> valid syntax
        |      |
        |      +--> application resolver or default token lookup
        |
        +--> malformed / ambiguous syntax
               |
               +--> resolver is not invoked
               +--> HTTP 400 + error="invalid_request"
```

The rejection path also distinguishes an application-owned policy response from a provider-generated authentication challenge:

```text
resolver rejects a syntactically valid Bearer credential
        |
        v
application response already has a 4xx status and a challenge?
        |
        +--> existing Bearer challenge
        |       -> preserve application status and Bearer challenge
        |
        +--> only another scheme's challenge
        |       -> preserve application status and existing challenge
        |       -> append a Bearer realm challenge (no inferred error)
        |
        +--> no prepared 4xx challenge
                |
                +--> callback supplied Bearer challenge
                |       -> preserve it and complete HTTP 401
                |
                +--> no Bearer challenge
                        -> valid token: HTTP 401 / invalid_token
                        -> malformed token: HTTP 400 / invalid_request
                        -> no credential: HTTP 401 / realm only
```

The provider does not infer `insufficient_scope` from a generic application denial. The application owns scope evaluation and supplies that specific Bearer error and required-scope value when appropriate.

| Study order | Independent scenario | Expected observation |
|---|---|---|
| 1. Positive baseline | Full permitted alphabet, optional padding, mixed-case scheme, and multiple SP | The exact configured token is accepted; the scheme is case-insensitive and the token value is unchanged. |
| 2. Missing credentials | No Authorization field | HTTP 401 carries a Bearer realm challenge without an error attribute. |
| 3. Default token lookup | Syntactically valid but unregistered token | HTTP 401 carries `error="invalid_token"`. |
| 4. Application invalid-token policy | Resolver callback supplies `error="invalid_token"` | The provider preserves the callback's challenge and completes HTTP 401. |
| 5. Callback rejection fallback | Resolver callback rejects a syntactically valid token without preparing a challenge | The provider adds the default `error="invalid_token"` challenge and returns HTTP 401. |
| 6. Missing separator | Bare `Bearer` with no SP | Rejected before resolver dispatch; HTTP 400 identifies `invalid_request`. |
| 7. Empty credential | One or more SP with no following token | Rejected before resolver dispatch. |
| 8. Alphabet boundary | A token containing a dollar sign | Rejected before resolver dispatch. |
| 9. Padding-only boundary | `===` without a token body | Rejected before resolver dispatch. |
| 10. Interior padding | `abc=def` | Rejected; `=` is permitted only after the non-empty token body. |
| 11. Complete-value boundary | A second credential after the first token | Rejected; trailing material is not silently ignored. |
| 12. Separator boundary | HTAB instead of the required SP | Rejected; the RFC 6750 grammar requires SP. |
| 13. Trailing whitespace | SP after the token | Rejected; the credential value must end after the optional padding. |
| 14. Field-occurrence boundary | Repeated Authorization field lines | Rejected as an ambiguous request before application resolver dispatch. |
| 15. Authorization policy | Application resolver prepares an `insufficient_scope` challenge and HTTP 403 | The provider preserves the application's 403 response and scope challenge. |
| 16. Challenge scheme boundary | Application 403 carries a Basic challenge but the selected provider is Bearer | The provider preserves HTTP 403 and the Basic challenge, then appends a Bearer realm challenge without inventing an error reason. |

Each scenario owns a fresh dummy TCP socket, session, resolver, provider, request, and response. The default credential-store positive and negative cases use different realm keys so the shared credential container cannot leak one scenario's token into another. The malformed-input cases also assert that the resolver callback was not invoked. The tests exercise the provider/resolver boundary without opening a network listener.

The generic credential map checks token identity only; it is not a JWT verifier and does not infer expiry, audience, or scope. The default resolver reports `invalid_token` for an unknown token. If an application resolver rejects a syntactically valid token without preparing a challenge, the provider supplies the default `invalid_token` challenge; an application-provided challenge is preserved. An application resolver can supply its own `WWW-Authenticate` error challenge; for an authorization-policy denial it prepares the 403 response and `insufficient_scope` challenge before returning false. The provider preserves an explicit 4xx response when it already carries a Bearer challenge. If the application response carries only another authentication scheme, the provider retains that response and appends its own Bearer realm challenge without inventing an error reason. Scope evaluation and the required-scope value remain application-owned; this test verifies response preservation, not a built-in scope engine.


### 2.3.5 OAuth 2.0 authorization-code binding and single-use redemption

RFC 6749 requires an authorization code to be bound to the client identifier and, when the authorization request included a redirect URI, to the same redirect URI at token exchange. A code is short-lived and must not be redeemed more than once. The built-in helper now stores the original client ID, registered redirect URI, and expiry with each code. The token-exchange path validates all three values and consumes the code atomically before granting tokens.

```text
Authorization request
  client_id + redirect_uri
          |
          v
  registered-client check
          |
          v
  session stores original values
          |
          v
  successful resource-owner sign-in
          |
          v
  authorization-code store
  { code, client_id, redirect_uri, expires_at }
          |
          v
  token exchange
  { code, client_id, redirect_uri }
          |
          v
  expiry + exact binding check
          |
          v
  atomic consume (erase once)
          |
          v
  access-token grant
```

| Study order | Independent scenario | Expected observation |
|---|---|---|
| 1. Positive and replay boundary | Code issued for a registered client and its exact redirect URI is redeemed twice | The matching client/redirect pair succeeds once; the second redemption is rejected. |
| 2. Client-binding boundary | A different client attempts redemption, followed by the original client | The different client is rejected; the failed attempt does not consume the rightful code. |
| 3. Redirect-binding boundary | The original client supplies a different redirect URI, then retries with the registered URI | The mismatched URI is rejected; the exact URI can still redeem the code. |
| 4. Expiry boundary | A code is issued with a zero-second lifetime | Redemption at the expiry instant is rejected. |
| 5. Unknown-code boundary | A code absent from the credential store is submitted | Redemption is rejected without changing another code's state. |
| 6. Legacy compatibility boundary | An unbound code is issued through the legacy custom-flow overload | The built-in bound-redemption path rejects it because no client/redirect binding was recorded. |

Each scenario constructs a fresh `oauth2_credentials` instance and registers its own client. The cross-client and redirect-mismatch cases intentionally perform a failed attempt and then a valid attempt within the same scenario: this proves that an incorrect binding does not consume the rightful code. No credential store or code is shared between scenarios.

The tests exercise the credential-store contract directly; they are not a browser-driven authorization flow, token-endpoint HTTP integration, PKCE test, or full authorization-server conformance suite. The provider integration is separately source-reviewed: the authorization request places the original client ID and redirect URI in session state, sign-in issues a bound code, and token exchange calls the atomic consume operation before token grant. The sign-in route's HTTP-method wiring, token response schema is covered by the separate handler-level group above; OAuth error/status mapping (HTTP-IG-14), duplicate request parameters, and invalid-redirect error handling remain separate findings.


### 2.3.6 OAuth 2.0 token endpoint success response schema

RFC 6749 §5.1 defines the successful token response. The built-in grant handlers now use one field builder so the same required fields and naming are applied consistently.

| Study order | Grant handler | Assertions |
|---|---|---|
| 1. Required response fields | Authorization Code | Non-empty access-token field, `token_type=Bearer`, standard `expires_in`, JSON content type, and no-store/no-cache headers |
| 2. Same schema through another grant | Password | The successful Password handler emits the same field names and cache policy; the refresh token is present when issued |
| 3. Grant-specific optional field | Client Credentials | Required success fields remain present and `refresh_token` is omitted, consistent with RFC 6749 §4.4.3 |

The three scenarios are independent: each creates a fresh `http_router`, OAuth credential store, request, and response. Each request object is opened with an HTTP/1.1 POST request line, then its parsed query key/value map is populated directly with that scenario's grant parameters before the handler is invoked. This deliberately isolates token-handler response serialization from URI/form-body parsing and token-endpoint route dispatch. No code, client, or request state is reused from the authorization-code storage group.

```text
fresh router + registered client
          |
          v
prepare one grant-specific request
          |
          v
invoke the matching token handler
          |
          v
inspect status + JSON + cache headers
          |
          +--> Authorization Code: refresh_token present
          +--> Password:           refresh_token present
          +--> Client Credentials: refresh_token absent
```

This group verifies successful response serialization from an independently prepared handler parameter map. It does not exercise application/x-www-form-urlencoded body parsing, token-endpoint route registration/dispatch, client authentication, duplicate-parameter policy, PKCE, OAuth error names/status mapping (HTTP-IG-14), or full network interoperability. The Client Credentials grant still uses the shared credential-store grant operation internally; the response test does not claim to change the separate refresh-token storage lifecycle.
### 2.4 HTTP response-body decoding and no-content scenarios — separate semantic test group

These seventeen cases live in `framing/testcase_gpt_http_response.cpp` and are dispatched by `testcase_gpt_http_response()`. Eight scenarios use `test_gpt_http_response_body()`: each invocation creates a fresh `http_response`, parses one serialized HTTP/1.x response, and checks the exact `open()` result. Successful cases also compare the application-visible response body. The HEAD case uses its own response object because it additionally checks retained representation metadata. The remaining focused cases create their own response objects and generated wire bodies. All seventeen scenarios are independent; no parsed response or body is reused by the next case.

They are kept separate from `testcase_gpt_http_framing()` because `http_response::open()` performs semantic body decoding and controls application-visible content after the wire-message boundary has been identified.

| Study order | Scenario | Expected observation |
|---|---|---|
| 1. Multi-chunk response | Two data chunks, terminal chunk, and trailer | Chunk markers and trailer are removed; body is exactly `Wikipedia`. |
| 2. Empty chunked response | Zero-sized terminal chunk | Parsing succeeds and the response body is empty. |
| 3. Unsupported transfer coding | `gzip, chunked` | Response parsing returns `not_supported`; encoded bytes are not exposed as content. |
| 4. Repeated transfer-coding fields | `gzip` followed by `chunked` in separate fields | The field values are combined in wire order; the unsupported combined transfer-coding chain returns `not_supported`. |
| 5. Malformed chunk terminator | Chunk data is not followed by CRLF | Response parsing returns `bad_data`. |
| 6. Incomplete chunk body | Chunk data ends before the declared size | Response parsing returns `more_data`. |
| 7. HEAD response | A response carries `Content-Length: 5` and representation bytes | Parsing succeeds, exposed content is empty, and the Content-Length metadata remains available. |
| 8. Informational response | `100 Continue` carries an unsupported transfer-coding field but no body | Parsing succeeds with empty content; body decoding is bypassed for the informational response. |
| 9. 204 response | A response carries Content-Length metadata and trailing representation bytes | Parsing succeeds and exposes no content. |
| 10. 304 response | A response carries representation-length metadata and trailing representation bytes | Parsing succeeds and exposes no content. |
| 11. Successful CONNECT response | A 2xx response is followed by bytes that belong to the tunnel | Framing ends at the response header and `http_response::open()` exposes no HTTP message body. This does not hand the tunnel stream to the caller. |
| 12. Unsuccessful CONNECT response | A non-2xx CONNECT response carries a Content-Length-delimited body | Ordinary response framing applies and the response body remains visible. |
| 13. Malformed Content-Encoding list | An empty list member precedes `gzip` | The malformed list does not cause partial decompression; the original body bytes remain visible. |
| 14. Case-insensitive Content-Encoding | Lowercase `content-encoding: gzip` | The field is found case-insensitively and the original body is recovered. |
| 15. Truncated gzip representation | The final gzip byte is removed | Failed decompression does not publish partial output; the original encoded representation remains available. |
| 16. Response object reuse | A gzip response is followed by a plain 201 response on the same object | The second status, headers, and body replace the first response state. |
| 17. Stacked Content-Encoding fields | `gzip` followed by `deflate` in separate fields | Both field occurrences are retained and decoded in reverse application order to recover the original body. |

The response-side no-content rule is split across two layers: `http_protocol::read_stream()` determines the response boundary using the originating request method and status, while `http_response::open()` prevents body bytes from becoming application-visible content. HEAD retains representation metadata even though the response has no message body; 1xx, 204, 304, and successful 2xx CONNECT responses are likewise treated as bodyless by these tests.

The gzip/deflate response fixtures use `binary_stream` as the chainable owner of generated bytes. The zlib API currently accepts `binary_t&` output, so the fixture crosses that API boundary through `binary_stream::get()`; subsequent byte removal uses chainable `erase()` rather than mutating the underlying vector directly. This keeps the fixture's byte-buffer construction and editing in the `binary_stream` interface without changing the compression API.

These direct parser tests establish the response-body semantics listed above. The separate `http_client` loopback group verifies interim-response sequencing, continuation after one delayed short read, the 101 response boundary, and EOF-delimited completion. Neither group establishes raw 101 upgrade-stream ownership, successful CONNECT tunnel handoff, or exhaustive behavior across arbitrary TCP segmentation.

#### Framing decision map

This map describes the currently tested parser boundary after the complete header section. It is not a complete HTTP/1.1 response-framing model.

```text
                complete header section
                          |
                          v
          parse Content-Length / Transfer-Encoding
                          |
             +------------+-------------+
             |                          |
      malformed/conflict           valid fields
             |                          |
             v                          v
           forged              Transfer-Encoding?
                                      |
                         +------------+------------+
                         |                         |
                        yes                        no
                         |                         |
             coding list valid and          Content-Length?
             final coding is chunked?              |
                         |               +---------+---------+
                   +-----+-----+         |                   |
                   |           |        yes                  no
                  no          yes        |                   |
                   |           |     body complete?     header boundary
                   v           v        |                   |
                 forged   parse chunks   +----+----+       complete
                                  |       |         |
                              malformed incomplete complete
                                  |       |         |
                                forged   data    complete
                                                   |
                                         request TE+CL only
                                                   |
                                             complete_close
```

`complete_close` is a deferred-close signal for the request-role TE+CL case. It does not mean that the socket is closed before application dispatch: the completed request remains available, and the server retires the session after the response/dispatch path. The response-role test expects ordinary `complete` and does not request server-side retirement.

#### Parser versus semantic body

The current tests distinguish message framing from application-body decoding:

```text
wire request bytes
   |
   v
http_protocol::read_stream()
   |
   +--> validates request boundary and reports consumed byte count
   |
   v
http_request::open_h1()
   |
   +--> Transfer-Encoding: chunked
   |      -> validate and remove chunk framing
   |      -> append chunk-data octets in order
   |
   +--> additional transfer coding present
   |      -> return not_supported
   |      -> HTTP server sends 501 and closes
   |
   v
application-visible request body (de-framed)


wire response bytes
   |
   v
http_client
   +--> snapshots the originating request method
   |
   v
http_protocol::read_stream()
   |
   +--> HEAD request, 1xx / 204 / 304 status, or successful 2xx CONNECT
   |      -> response boundary is the header terminator
   |
   +--> ordinary response
   |      -> identifies the existing framed response boundary
   |
   v
http_response::open()
   |
   +--> HEAD / 1xx / 204 / 304 / successful 2xx CONNECT
   |      -> expose no HTTP message content
   |      -> retain representation metadata fields
   |
   +--> Transfer-Encoding: chunked
   |      -> remove chunk-size lines and trailers
   |      -> concatenate chunk-data octets
   |
   +--> Content-Encoding
          -> apply the existing entity-content decoding path
   |
   v
application-visible response content
```

The parser's `complete` state proves only the wire-message boundary. The request and response semantic objects separately remove the mandatory `chunked` transfer coding before exposing their bodies. For responses, the originating request method is passed to both the framing parser and response model: HEAD, all 1xx, 204, 304, and successful 2xx CONNECT responses end at the header terminator and expose no HTTP message content; unsuccessful CONNECT responses retain ordinary response-body framing. The request loopback case asserts that the application receives `Wikipedia` without chunk markers or trailers. The response-body cases directly assert multi-chunk and empty-body decoding, unsupported/repeated transfer-coding rejection, malformed/incomplete decoder results, reverse-order decoding of supported stacked Content-Encoding values, preservation of the original body for malformed coding lists, and the method/status no-content rules. The current request and response paths do not decode preceding transfer codings such as `gzip`, `deflate`, or `compress`; the request server returns `501 Not Implemented` and closes, while response parsing returns `not_supported` and the client does not publish a parsed response.

### 2.4.1 HTTP/1.1 Expect: 100-continue — header/body timing boundary

Eight direct framing cases in `framing/testcase_gpt_http_framing.cpp` cover the Expect parser decision in increasing complexity: an expectation without a framed body; an explicit zero-length Content-Length; complete fixed-length and chunked bodies already present in the buffer; incomplete fixed-length and chunked bodies; an unsupported expectation; and an HTTP/1.0 request carrying the HTTP/1.1 expectation. The same file adds four `network_stream` integration cases: a body already queued before framing (no interim response), a body arriving over multiple reads (one interim response only), a pipelined follow-on request that must receive its own interim response after the prior request completes, and control-output buffer clear/write failures that must propagate while preserving pending response bytes and the close action. Together with the two existing stream cases, the file now has six stream integrations.

The live-server group has six independent Expect cases. The fixed-length and chunked cases send only the request headers, wait for the server's `100 Continue`, and send the body only after receiving it. This is the important deadlock-prevention sequence: the server must not wait for the body before issuing the interim response. The zero-length body case proves that no unnecessary interim response is sent; the unsupported expectation and HTTP/1.0 cases verify final `417 Expectation Failed` responses without application dispatch. The partial-control-send case forces the server socket to accept a short 100 response write and verifies that the generic server closes the peer without dispatching the request.

```text
Client                         HTTP/1.1 server
  |                                  |
  |-- headers + Expect: 100-continue>|
  |                                  | parse complete header
  |                                  | body is still pending
  |<------------- 100 Continue ------|
  |                                  |
  |-- request body ----------------->|
  |                                  | finish message framing
  |                                  | dispatch complete request
  |<------------- final response ----|
```

`protocol_state_t::header` means the header boundary is known but the request is not complete. The raw input remains queued; the request is not copied to the application stream. The stream continues scanning transport nodes already queued for this consume pass: if those nodes complete the body, the HTTP protocol session clears its pending interim output and the request is published without sending 100. Otherwise the protocol session exposes one opaque control response containing `100 Continue`. It does not repeat that response while one body arrives over multiple reads, and resets its one-shot state after completion so a following pipelined request can request its own 100. The generic `network_server` only forwards protocol control bytes; it neither identifies HTTP nor constructs status lines. An unsupported expectation or HTTP/1.0 use of `100-continue` follows the HTTP-owned `expectation_failed` path, which produces `417` and requests connection closure.

These cases cover only the Expect timing/rejection slice. They do not establish full HTTP/1.1 conformance, external interoperability, or a body-arrival timeout policy.

### 2.5 HTTP/2 inbound request message assembly — Content-Length and trailers

This group exercises `http2_session::consume()` after frame decoding. It is separate from generic HTTP/2 frame compose/read tests and from the existing session tests for repeated fields, Cookie combination, and client-originated PUSH_PROMISE rejection.

Each scenario creates a fresh `http2_session`, HPACK encoder/dynamic table, stream ID, and frame sequence. Only initial and trailing field blocks within one scenario share an encoder table, because HPACK compression state belongs to that connection.

```text
initial HEADERS + CONTINUATION
        |
        v
decode initial field section
        |
        +--> Content-Length (if present): validate decimal value(s)
        |
        v
DATA frame(s) -> append decoded content octets
        |          Pad Length and padding are not content
        +--> total > Content-Length -> RST_STREAM(PROTOCOL_ERROR)
        |
        v
optional trailing HEADERS / CONTINUATION
        |
        +--> decode into request trailer collection
        |    (never merge into initial headers)
        v
END_STREAM
        +--> declared length differs -> RST_STREAM(PROTOCOL_ERROR)
        +--> exact match or no Content-Length -> publish completed request
```

| Study order | Scenario | Expected observation |
|---|---|---|
| 1 | Content-Length zero with END_STREAM on initial HEADERS | A zero-content request completes without DATA. |
| 2 | Content-Length across multiple DATA frames | Content octets are accumulated across frames and compared as one message total. |
| 3 | Identical repeated Content-Length field lines | Equal decimal values agree; the body is accepted. |
| 4 | Content-Length absent | DATA content is accepted without inventing a length constraint. |
| 5 | Padded DATA | Only decoded application data octets count; Pad Length and padding do not. |
| 6 | Trailing HEADERS after DATA | Trailer fields remain in `http_request::get_http_trailer()`; initial headers and body remain separate. |
| 7 | Short body at END_STREAM | The stream is reset with PROTOCOL_ERROR and no request is dispatched. |
| 8 | Body exceeds Content-Length | The stream is reset as soon as the overrun is observed; no request is dispatched. |
| 9 | Conflicting repeated Content-Length values | Different decimal values are rejected with RST_STREAM/PROTOCOL_ERROR. |
| 10 | Malformed Content-Length | The stream is reset with PROTOCOL_ERROR before application dispatch. |

The Content-Length parser accepts repeated field lines only when each trimmed decimal value is identical. Comma-combined values, non-decimal characters, empty values, and overflow are rejected. A mismatch is a stream-scoped error: the session emits RST_STREAM with PROTOCOL_ERROR and retains the connection for subsequent streams.

The test group covers inbound request assembly only. Trailer pseudo-header validity remains in HTTP-IG-20 / HTTP-VG-27; stream sequencing and lifecycle remain in HTTP-IG-45 / HTTP-VG-53; malformed HPACK atomicity remains in HTTP-VG-37. Outbound response status/method semantics belong to HTTP-IG-47 and are not covered here.

### 2.6 Live HTTP-server scenarios — request behavior to connection lifecycle

The HTTP connection source contains fourteen scenarios in this order. Six Expect cases use `test_gpt_http_connection_expect_case()`; each owns a fresh callback state, adapter, listener, HTTP server, and client. The six ordinary request/response cases use `test_gpt_http_connection_case()`. The idle-peer and Basic-authentication loopback cases have dedicated setups; the latter routes requests through `http_router` and the built-in Basic credential store.

| Study order | Test function | Input / action | Main observations |
|---|---|---|---|
| 1. Zero-length Expect body | `testcase_gpt_http_connection_expect_no_body()` | Send Expect with `Content-Length: 0` | No unnecessary 100 is sent; the header-complete request is dispatched and receives the final response. |
| 2. Fixed-length Expect | `testcase_gpt_http_connection_expect_100_continue()` | Send HTTP/1.1 headers with Content-Length and Expect, then wait before sending the body | Server sends 100 first; application dispatch remains zero until the body arrives; final response follows. |
| 3. Chunked Expect | `testcase_gpt_http_connection_expect_chunked_100_continue()` | Send HTTP/1.1 headers with Transfer-Encoding: chunked and Expect, then wait before sending chunks | Server sends 100 first; chunked body is de-framed before application dispatch. |
| 4. Unsupported expectation | `testcase_gpt_http_connection_expect_unsupported()` | Send an unsupported expectation with a declared but unsent body | HTTP 417, connection closure, and zero application dispatches. |
| 5. HTTP/1.0 expectation | `testcase_gpt_http_connection_expect_http10()` | Send HTTP/1.0 with Expect: 100-continue and a declared but unsent body | No HTTP/1.1 100 is sent; HTTP 417 is returned, the connection closes, and the application is not dispatched. |
| 6. Empty chunked body | `testcase_gpt_http_connection_empty_chunked_body()` | Zero-sized terminal chunk with no data chunks | Application is still dispatched and receives an empty request body. |
| 7. Chunked body delivery | `testcase_gpt_http_connection_chunked_body()` | Chunked request with extensions and a trailer | Application receives the de-framed `Wikipedia` body; chunk markers and trailer bytes are absent. |
| 8. Unsupported transfer coding | `testcase_gpt_http_connection_unsupported_transfer_coding()` | Repeated Transfer-Encoding fields: `gzip` followed by `chunked` | HTTP 501, connection EOF, and zero application dispatches. |
| 9. Malformed request | `testcase_gpt_http_connection_malformed_framing()` | Conflicting Content-Length fields | HTTP 400, zero application dispatches, and peer EOF. |
| 10. Deferred retirement | `testcase_gpt_http_connection_te_cl()` | TE+CL request followed by a pipelined request | One application dispatch, HTTP 200 response, and peer EOF after deferred retirement. |
| 11. Input boundary | `testcase_gpt_http_connection_input_limit()` | Request exceeding the configured 4 KiB buffered-input limit | Zero application dispatches, no invented HTTP status, and peer EOF. This does not assert a body-specific 413 policy. |
| 12. Idle HTTP peer | `testcase_gpt_http_connection_shutdown_idle_peer()` | Dispatch a complete request without sending a response, then stop and destroy the server | The accepted idle peer observes EOF during server shutdown. |
| 13. Basic authentication | `testcase_gpt_http_connection_basic_authentication_loopback()` | Send three independent loopback requests: no Authorization, incorrect Basic credentials, then the configured username/password | The first two requests receive 401 with the configured `WWW-Authenticate: Basic` realm and never reach the route handler. The valid Base64 credential receives 200 and reaches the handler exactly once. The client explicitly sends the credential retry; this is not automatic challenge negotiation in `http_client`. |
| 14. Partial 100 send | `testcase_gpt_http_connection_expect_partial_control_send()` | Send Expect headers while the server socket accepts a short 100-control write | `network_session::send()` reports `send_failure`; the server closes the peer, no complete 100 is delivered, and application dispatch remains zero. This injected transport failure is deliberately last. |

The six Expect scenarios use independent fixtures. The dispatch starts with the zero-length-body case, then fixed-length and chunked request bodies, followed by rejection behavior; the injected partial-send failure is last. The fixed-length and chunked cases deliberately pause between header and body transmission so the test proves response timing rather than merely finding a 100 status somewhere in a completed exchange. The partial-send case forces a short socket write and asserts peer EOF with zero dispatch; the unsupported-expectation and HTTP/1.0 cases stop after the final 417 response, with no body sent and no application callback. The six ordinary request/response scenarios share a helper, not runtime state. The helper builds an HTTP/1-only server on an ephemeral port, connects a fresh loopback client, and sends one complete request. Closure cases read until peer EOF; the chunked-body case reads through its expected response body and then closes its keep-alive client. The idle-peer scenario uses a dedicated handler that increments its local counter but sends no response. The Basic-authentication scenario exercises the complete server routing boundary: `http_server::consume()` → `http_router::route()` → `basic_authentication_provider` → the realm's built-in `basic_credentials` store → the protected URI handler. It uses a fresh TCP connection for each of the challenge, rejected-credential, and accepted-credential requests.

#### HTTP server lifecycle

```text
fresh scenario state
       |
       v
http_server_builder -> HTTP/1 server on ephemeral port
       |
       v
fresh loopback TCP client -> send request headers
       |
       +--> Expect supported + body pending
       |       -> protocol_state_t::header
       |       -> HTTP protocol session creates 100 Continue control output
       -> network_server forwards opaque protocol bytes
       |       -> client sends body
       |
       +--> unsupported Expect / HTTP/1.0 Expect
       |       -> expectation_failed -> 417 + close
       |
       +--> no body / body already buffered
               -> complete message
       |
       v
http_server::consume() receives only complete requests
       -> application callback -> final response
       |
       v
assert status + body + dispatch count + connection state
       |
       v
stop and destroy server
```

### 2.7 Direct Net transport and session-send checks — selected adapter behavior

The group in `testcase_gpt_net_transport.cpp` contains two direct adapter-shutdown scenarios and one generic session-send contract scenario, not HTTP connection cases. The partial-send case injects a successful socket result with a short byte count and verifies that `network_session::send()` returns `send_failure`; the generic server treats any non-success control send as a close condition.

| Study order | Test function | Selected transport implementation | What is verified |
|---|---|---|---|
| 1. Partial stream send | `testcase_gpt_net_transport_partial_stream_send()` | Fake `server_socket` returning a short byte count | A socket success with fewer bytes than requested is surfaced as `send_failure`, not full-send success. The generic server's control-output path treats that non-success result as a close condition. |
| 2. TLS accepted-session shutdown | `testcase_gpt_net_transport_tls_idle_peer_shutdown()` | Trial TLS server socket | A raw TCP peer is accepted and registered; `network_server::close()` retires the idle accepted session and the peer observes EOF. No TLS handshake is performed. |
| 3. UDP/DTLS listener shutdown | `testcase_gpt_net_transport_dtls_listener_shutdown()` | Trial DTLS server socket | The listener receive is armed; shutdown drains the pending listener receive operation without a peer datagram. |

The Net path is adapter-based: different socket adapters can be selected for a server. The two shutdown tests select the Trial TLS and Trial DTLS implementations to exercise their shutdown paths; they do not imply that Trial is the whole Net implementation. They do not test the OpenSSL adapter, a completed TLS handshake, DTLS peer-cookie/session creation, or DTLS handshake teardown.

The UDP/DTLS test also relies on the listener setup error propagation in `network_server::event_loop_run()`: a successful startup result means listener lookup, multiplexer registration, and initial receive arming succeeded before producer workers started.


### 2.8 HTTP client request/response lifecycle — direct loopback coverage and source trace

The synchronous client URL path is implemented in `sdk/net/http/http_client.cpp`; request-target serialization is completed by `http_request::compose()` in `sdk/net/http/http_request.cpp`. The dedicated `testcase_gpt_http_client.cpp` group contains eight independently dispatched scenarios. Each scenario constructs a fresh callback state, TCP adapter, ephemeral HTTP listener, server, and `http_client`; no request counter or connection from an earlier scenario is reused.

| Study order | Test function | Server response / client action | What to learn |
|---|---|---|---|
| 1. URL selection | `testcase_gpt_http_client_url_request()` | Request an endpoint selected by the URL overload on an ephemeral loopback port. | The URL argument selects the actual remote endpoint. |
| 2. Fragment removal | `testcase_gpt_http_client_omits_fragment()` | Request `/client%23section?mode=study#fragment` and capture the parsed request target at the server callback. | A direct composition assertion confirms `%23` remains escaped in the serialized request-target; the loopback server then observes `#section` after its URI helper decodes that path octet. The query remains intact and the literal `#fragment` is omitted; a URI fragment is client-side reference information. |
| 3. Interim responses | `testcase_gpt_http_client_interim_responses()` | One write contains `100 Continue`, `103 Early Hints`, and final `200 OK`. | The client skips non-final informational responses and returns the final response. |
| 4. Incomplete short read | `testcase_gpt_http_client_short_read()` | The response is sent in a 120-byte first chunk followed by a delayed remainder. | A successful transport read can still leave the HTTP message incomplete; the client must read again. |
| 5. Keep-alive reuse | `testcase_gpt_http_client_keep_alive_reuse()` | Two requests are made through one client without an explicit close. | A completed response does not by itself require the client to discard a reusable connection. |
| 6. Explicit reconnect | `testcase_gpt_http_client_reconnect_after_close()` | The client completes one request, closes, and then requests the same URL again. | `close()` resets the client transport so a later request can establish a new connection. |
| 7. Upgrade boundary | `testcase_gpt_http_client_switching_protocols()` | The server returns `101 Switching Protocols`. | 101 is surfaced as a distinct response boundary, not skipped as an ordinary interim response. |
| 8. EOF-delimited body | `testcase_gpt_http_client_close_delimited_response()` | A response without `Content-Length` or `Transfer-Encoding` is followed by peer close. | EOF completes the close-delimited response body. |

The keep-alive and reconnect cases intentionally contain two requests within one scenario because the relationship between those requests is the behavior under test. They do not share state with any other test case. The URL overload selects the endpoint parsed from its argument. Its request-target is derived from the original URL's raw path/query and stops before a literal fragment delimiter. `http_request::compose()` populates parsed URI accessors, then restores the supplied request-target spelling for serialization so an escaped `%23` is not decoded into a literal `#` on the outbound request line. The request writer advances by the transport-reported `cbsent` count until the complete serialized request has been sent. The response reader distinguishes transport results from HTTP framing state:

The isolation boundary is visible in the dispatcher: every function below creates its own fixture. The only repeated operations are the two-request sequences whose connection relationship is the explicit subject of that one case.

```text
 testcase_gpt_http_client()
          |
          +--> URL selection       -> fresh fixture A -> one request
          +--> fragment removal  -> fresh fixture B -> one request with query + fragment input
          +--> interim responses   -> fresh fixture C -> one request
          +--> incomplete read     -> fresh fixture D -> one request
          +--> keep-alive reuse    -> fresh fixture E -> two requests, same client
          +--> explicit reconnect -> fresh fixture F -> close, then request again
          +--> 101 boundary       -> fresh fixture G -> one request
          +--> EOF-delimited body -> fresh fixture H -> one request, peer closes

 Each fixture owns its callback state, adapter, listener, server, and client.
 No fixture state or connection is passed to the next function.
```


```text
http_client::request(url)
  -> split_url(url) for scheme, host, and port
  -> derive origin-form request-target from the original URL
       -> locate the authority boundary
       -> retain the raw path and query octets
       -> stop before a literal # fragment delimiter
       -> use / when the URL has no path
  -> http_request::compose() populates parsed URI fields and preserves the raw request-target spelling
  -> serialize the request
  -> client_socket::send() until cbsent covers the full request
  -> client_socket::read(128-byte buffer)
       |
       +--> more_data -> client_socket::more()
       |
       +--> success with incomplete HTTP message -> start another read()
       |
       +--> closed -> signal EOF to http_protocol and run final framing pass
  -> network_stream::produce(raw bytes)
  -> network_stream::write(http_protocol)
  -> consume linked network_stream_data output chain
       |
       +--> skip and release non-101 informational response nodes
       +--> return 101 as a distinct response boundary
       +--> return the final non-informational response
       +--> release every consumed node exactly once
```

The client also closes both TLS and plain TCP sockets through `close()`, allowing explicit close/reconnect and the tested keep-alive reuse path. The response framer handles HEAD, 1xx, 204, 304, and successful 2xx CONNECT as header-terminated no-content responses. Ordinary responses without Content-Length or Transfer-Encoding remain incomplete until transport EOF, at which point the remaining buffered bytes form the close-delimited body.

The following boundaries remain distinct from response sequencing:

1. **101 upgrade stream ownership:** the client returns the parsed 101 response, but it does not expose ownership of the live transport or bytes buffered after the header as an upgraded-protocol stream.
2. **CONNECT tunnel ownership:** successful 2xx CONNECT response framing now stops at the header and the response object does not expose tunnel bytes as an HTTP body. The current request-method enum/client API does not provide a CONNECT tunnel interface, so post-header bytes are not handed to the caller.
3. **Deterministic short-write regression:** the send-all loop checks transport progress and count bounds, but the current loopback request does not force a partial successful native TCP send. That branch is source-reviewed, not specifically proven by a forced-short-write test.
4. **Segmentation breadth:** the delayed-short-read loopback case covers one split-response pattern, not every possible TCP segmentation pattern.
5. **Transfer-coding breadth:** transfer codings preceding `chunked` remain unsupported; the request path rejects them and response parsing returns `not_supported`.
6. **Connection recovery breadth:** one keep-alive reuse and one explicit close/reconnect path are covered; stale or peer-closed connection recovery is not established.



## 3. Study scope and boundaries

### 3.1 What the current assertions establish

- HTTP field-name case-insensitivity for Content-Length.
- HTTP authentication scheme-token case-insensitivity for Basic, Digest, and Bearer; the Bearer credential value remains exact and a longer token sharing the Bearer prefix is rejected.
- Legacy HTTP/1.x request and response header unfolding: SP/HT continuation lines attach to the immediately preceding field occurrence with one normalized SP; orphan continuations are rejected. The framing parser applies the same unfolding before Content-Length / Transfer-Encoding decisions.
- Incomplete versus complete fixed-length and chunked message boundaries; HTTP/1.1 Expect: 100-continue header/body timing, one-shot interim response, 417 rejection, and no-dispatch-before-body behavior.
- Chunk-size, chunk-data, trailer, transfer-coding order, parameter grammar, and repeated-field cases listed above.
- The request/response role distinction for TE+CL.
- Response-body semantic decoding: chunk markers and trailers are removed, empty chunked responses remain empty, unsupported/repeated transfer-coding fields are rejected, malformed/incomplete chunk bodies preserve their decoder error results, supported stacked Content-Encoding values are decoded in reverse application order, malformed coding lists do not trigger partial decoding, and HEAD / 1xx / 204 / 304 / successful 2xx CONNECT responses expose no HTTP message content; a non-2xx CONNECT response retains its ordinary body.
- First-message byte count, preservation of the pipelined next request after a chunked message, and pipelined-input discard for TE+CL at the parser/network-stream boundary.
- Header and trailer field-value octet validation, including rejection of control octets outside SP/HTAB and visible/obs-text ranges.
- Live HTTP server behavior for partial 100-control sends, fixed-length and chunked Expect: 100-continue, bodyless Expect, unsupported/HTTP/1.0 417 rejection, non-empty and empty chunked body delivery, unsupported transfer coding rejection, TE+CL retirement, malformed framing, buffered-input limit, and idle-peer shutdown.
- Direct Trial TLS accepted-session shutdown and Trial UDP/DTLS pending-listener-receive shutdown.
- Eight independent synchronous `http_client::request(url, ...)` loopback scenarios: URL endpoint selection; fragment omission while retaining the query; coalesced `100 Continue` / `103 Early Hints` skipping; continuation after a deliberately incomplete short read; two requests on one keep-alive connection; explicit close followed by reconnect; `101 Switching Protocols` as a distinct response boundary; and close-delimited body completion at peer EOF. Each scenario owns a fresh fixture and callback state. The two-request keep-alive and reconnect sequences are intentional within-scenario procedures, not dependencies on another testcase.
- Per-case state isolation: parser/stream instances and live server/adapter/client/callback state are local to each scenario.

### 3.2 What is not established

- Decoding of transfer codings preceding `chunked` (for example `gzip`, `deflate`, or `compress`); these are rejected with HTTP 501 and connection closure rather than exposed as application content.
- Raw upgraded-protocol handoff after `101 Switching Protocols`; the client test verifies only that 101 is surfaced as a distinct response boundary, not that post-header bytes are preserved or exposed.
- Repeated HTTP client requests beyond the single keep-alive reuse scenario covered here, including recovery from a peer-closed or stale connection.
- Successful CONNECT tunnel handoff and preservation/exposure of bytes received after the response header; only the HTTP response boundary and no-content semantics are covered.
- Exhaustive coverage of arbitrary TCP segmentation beyond the delayed short-read scenario.
- A body-specific 413 policy or separate large-header versus large-body classification for the configured buffered-input limit.
- OpenSSL-adapter shutdown, completed TLS handshake teardown, DTLS peer-cookie/session lifecycle, or DTLS handshake teardown.
- HTTP/2, HTTP/3, QUIC, or general HTTP interoperability; the Expect tests are loopback server regressions, not external-client interoperability, and do not define a timeout policy for clients that never send a body after 100 Continue.

## 4. Relationships

- [Network testcase group](../README.md) — network testcase registration and group structure.
- [HTTP testcases](../http/README.md) — existing HTTP URI, request/response, authentication, and HTTP/2 frame tests.
- [HTTP family implementation review — Stage 115](../../../../rfc/http-family-implementation-review.md#stage-115--propagate-udpdtls-listener-setup-failures--2026-12-14) — UDP/DTLS listener setup and shutdown evidence.
- [HTTP family implementation review — Stage 116](../../../../rfc/http-family-implementation-review.md#stage-116--http-gpt-testcase-structure-and-study-guide--2026-12-14) — testcase organization, isolation, and study sequence.
- `test/testcase/net/sample.cpp` — registers `testcase_gpt()`.
- `testcase_gpt.cpp` — small group dispatcher.
- `framing/testcase_gpt_http_framing.cpp` — HTTP protocol parser, Expect header/body timing, and network-stream boundary cases (51 parser vectors plus six stream integrations).
- `framing/testcase_gpt_http_header_folding.cpp` — request/response header continuation-line semantics and framing-boundary consistency (twelve semantic cases per parser plus ten framing cases).
- `framing/testcase_gpt_http_response.cpp` — direct response semantic body-decoding cases.
- `connection/testcase_gpt_http_connection.cpp` — thirteen isolated live HTTP-server cases, including six Expect timing/rejection and control-send scenarios.
- `testcase_gpt_http_client.cpp` — eight isolated synchronous HTTP client loopback scenarios, ordered from URL selection and fragment-free request-target construction through interim/short-read handling and connection lifecycle to 101 and EOF-delimited boundaries.
- `testcase_gpt_net_transport.cpp` — two direct Net adapter shutdown cases and one generic network-session partial-send case.

## 5. References

- RFC 1945, RFC 2068, RFC 2616 — original HTTP/1.x message framing requirements and their successor HTTP/1.1 context.
- RFC 9112 — successor HTTP/1.1 message syntax and framing context; successor behavior is not silently treated as the original finding's entire scope.
