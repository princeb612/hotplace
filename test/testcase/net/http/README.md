## Publication

```text
hotplace source tree
Edition 2 · Revision 1166
Source base : Revision 1166
Documented with GPT-6
— source structure, implementation & tests
```

# HTTP Testcases

## 1. What

`test/testcase/net/http/` covers HTTP URI parsing, request/response handling, authentication helpers, HTTP/2 frame serialization and parsing, and YAML-driven HTTP/2 frame consumption. These are source-level component tests and supplied capture-vector processing; they are not a live socket-level HTTP/2 interoperability suite.

| Source | Role |
|---|---|
| `testcase_http.cpp` | URI/query parsing, request/response fields, form-encoded body parameters, URL unescaping, Basic and Digest authentication |
| `testcase_http2_frame.cpp` | Known-answer HTTP/2 frame composition and parse/compose comparisons |
| `../gpt/http2/testcase_gpt_http2_hpack_state.cpp` | Connection-scoped HPACK direction, peer SETTINGS_HEADER_TABLE_SIZE, and CONTINUATION size-update placement |
| `testvector_http2.cpp` | Feed YAML frame bytes through the network stream/protocol and HTTP/2 session path |
| `testvector_http2.yml` | Capture-derived frame sequences, descriptions and direction metadata |

## 2. How

### 2.1 URI and query parsing

1. Supply each URI or request target to `split_url` and check the fields explicitly asserted by the case, such as scheme, host, default port, full URI, path, query, and fragment.
2. For query-string cases, call `http_uri::to_keyvalue` to recover parameters such as `response_type`, `state`, `redirect_uri`, and `code`.
3. Compare the selected parsed fields and parameter values with their expected values.
4. Treat the verbose-only dump of split fields and decoded query pairs as diagnostics; only explicit assertions are checks.

### 2.2 Request and response handling

1. Open the supplied HTTP/1.1 request and inspect the parsed URI, method, and selected header fields.
2. Build a response and check its status code, content size, and content type.
3. Open the fixed 401 response and check its status, Content-Length, body size, Content-Type, and selected fields parsed from `WWW-Authenticate`.
4. For form-encoded-body cases, construct requests using query parameters and body parameters, serialize the requests, compare the resulting request streams, and check the recovered `client_id` values. The implicit query-to-form-body construction is a POST case under RFC 6750; GET query parameters remain in the request-target.
5. Run the URL-unescaping cases and compare the selected decoded URL values. These cases cover the supplied examples rather than every HTTP grammar branch.

### 2.3 Basic and Digest authentication

1. For Basic authentication, configure the credential resolver and use the dummy TCP socket/session setup; the test does not establish a real network exchange.
2. Construct the Authorization header and submit the correct password, then assert success.
3. Submit the incorrect password and assert failure.
4. For Digest cases, provide the selected algorithm and challenge/request parameters, then run the digest calculation or resolver path and check the explicit positive or negative outcome.
5. If the configured OpenSSL version is below the required minimum, the test records `not_supported`; that branch is not successful verification of the unsupported algorithm. Verbose intermediate calculations are diagnostic output.

#### RFC 7616 §3.9.2 — UTF-8 userhash with SHA-512-256

**Scenario:** Authenticate the RFC example's non-ASCII username through the normal Digest provider and credential-store path, rather than calculating the response from a plaintext username injected into the parsed directives.

**Action:**
1. Percent-decode `J%C3%A4s%C3%B8n%20Doe` to its UTF-8 octets.
2. Calculate `SHA-512-256(username ":" realm)` and compare it with the corrected userhash vector.
3. Register the plaintext username and password with `digest_credentials::add(realm, algorithm, username, password)`; seed the session with the example nonce and opaque.
4. Submit an Authorization header containing the hashed username and `userhash=true` through `http_authentication_resolver::resolve()`.
5. Let `prepare_digest_access()` validate the request directives, `digest_credentials::verify()` map the hash back to the registered username/password, and `auth_digest_access()` verify the response.

**Expected:** The userhash equals `793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b`, and the resolver authenticates the request using the corrected SHA-512-256 response vector `3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5`. The RFC's originally printed SHA-512-256 values are not used; the test follows the proposed correction in Errata 4897.

```text
UTF-8 username + realm
        |
        v
SHA-512-256 userhash ------> Authorization (username=<hash>, userhash=true)
                                      |
                                      v
                              Digest provider
                                      |
                                      v
                           prepare_digest_access
                                      |
                                      v
                         digest_credentials::verify
                         hash -> username/password
                                      |
                                      v
                            auth_digest_access
                                      |
                                      v
                              authentication
```

**Boundary:** This case verifies that the non-ASCII username is hashed as UTF-8 octets and that the userhash credential mapping is exercised. It does not verify challenge-side `charset=UTF-8` advertisement; `request_auth()` currently does not emit that parameter.

### 2.4 HTTP/2 frame compose/read

1. Construct the first HTTP/2 frame and supply the expected serialized bytes as a hexadecimal vector.
2. Call `do_test_http2_frame(frame1, frame2, text, expect)` to serialize the constructed frame.
3. Compare the complete serialized byte sequence with the expected hex vector.
4. Read the expected bytes into the second frame, serialize that frame, and compare the first serialized buffer with the reserialized buffer.
5. Repeat for the provided SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY, and ALTSVC examples. HEADERS/CONTINUATION examples prepare their header payloads through HPACK.
6. For malformed SETTINGS cases, first serialize a valid SETTINGS frame with `http2_frame_settings::write()`, then truncate the payload and adjust only the declared length to exercise each incomplete tuple size (one through five octets). A separate valid frame is changed only by setting ACK while retaining its payload, or by removing one payload octet without changing the declared length. The nonzero-offset rollback case prefixes three sentinel octets and requires the reader to restore the caller's cursor to offset 3.
7. Feed a non-six-byte SETTINGS payload and a non-empty ACK payload through `http2_protocol::consume()`; decode each generated GOAWAY with the production frame reader and require connection-level `FRAME_SIZE_ERROR`.
8. Mutate a production-generated SETTINGS frame to use a non-zero stream identifier, and repeat with an empty ACK frame; require connection-level `PROTOCOL_ERROR` in both cases.
9. Set only the reserved high bit on a production-generated SETTINGS frame. Verify the frame reader reports stream identifier zero and the protocol path accepts it as connection-scoped SETTINGS rather than treating the reserved bit as part of the identifier.
10. Concatenate two production-generated SETTINGS frames and pass the buffer through `http2_protocol::read_stream()`. Decode each exact frame range separately and verify that the first frame does not consume bytes from the following frame.
11. For malformed WINDOW_UPDATE payloads, serialize a valid four-octet increment and mutate only the declared payload length to zero, three, or five. Require the frame reader to reject each shape and restore its input cursor.
12. Prefix a three-octet truncated WINDOW_UPDATE frame with three sentinel octets and begin decoding at offset 3; require cursor rollback to that offset. Pass the same malformed frame through `http2_protocol::consume()`, then decode the generated GOAWAY and require stream 0 / `FRAME_SIZE_ERROR` with no request published.
13. Start from a production-generated HEADERS frame with a one-octet fragment, set PADDED, and mutate the Pad Length to exceed the remaining payload. Require decode failure and restoration of the nonzero input cursor.
14. Start from a production-generated PUSH_PROMISE frame, insert the Pad Length octet, set PADDED, and declare padding beyond the bytes remaining after the promised-stream identifier. Require decode failure and cursor restoration.
15. Reuse one DATA frame reader: first decode a valid frame, then attempt a malformed padded DATA frame with a different stream identifier. Require the failed decode to restore the input cursor and preserve the previously committed frame header metadata and DATA payload.
16. Reuse one SETTINGS frame reader for two valid frames with different setting sets. Generate both normal wire frames with `http2_frame_settings::write()` and decode them with `http2_frame_settings::read()`; inspect values through `find()` rather than duplicating the SETTINGS wire codec in the testcase. Require the second successful read to replace the prior map, including removing identifiers absent from the second frame; then feed an incomplete tuple and require failure/cursor rollback while preserving the last committed setting set. Finally decode an empty ACK on the same reader and verify that no entries from the previous frame remain. Malformed cases begin with production-generated frames and mutate only the specific length, flag, or reserved bit under test.
17. Reuse one HEADERS reader after decoding a frame with PADDED and PRIORITY fields, then decode a plain HEADERS frame. Re-serialize and require exact equality with the plain frame, proving omitted padding and priority metadata were reset. Repeat with a padded PUSH_PROMISE followed by a plain PUSH_PROMISE; require exact re-serialization equality so stale padding does not reappear.
18. Reuse DATA, CONTINUATION, GOAWAY, and ALTSVC readers across populated and empty-payload frames. Verify DATA bytes/padding, CONTINUATION fragment, GOAWAY debug bytes, and ALTSVC origin/value are cleared when the next successful frame carries empty fields; require exact re-serialization of each empty frame.

### 2.5 HTTP/2 request field-section validation

**Scenario:** Decode a request field section through the production HPACK and HTTP/2 protocol path, including valid controls and malformed field-name / field-section cases.

**Action:**
1. Encode request pseudo-fields and ordinary fields through the production HPACK encoder.
2. Confirm a lowercase field-name token, a complete ordinary request, and field values with interior SP / HTAB are accepted.
3. Start from production-generated valid HEADERS frames and mutate only the first octet of `x-test` to uppercase `X`; separately mutate the field value to NUL, LF, CR, leading SP, and trailing HTAB. Require a stream-scoped protocol error for each malformed field.
4. Encode each connection-specific field (`connection`, `proxy-connection`, `keep-alive`, `transfer-encoding`, `upgrade`) and require rejection.
5. Accept `te: trailers`; start from its production-generated field block and mutate one value octet so the value is no longer `trailers`; require rejection.
6. Exercise pseudo-header order (including across HEADERS / CONTINUATION), duplicate and unknown pseudo-header rejection, required ordinary-request fields, and ordinary CONNECT's required `:authority` / absent `:scheme` and `:path` shape.
7. Place an invalid CR octet in a production-encoded trailer field value and require the same stream-local rejection. Decode every stream error through the production RST_STREAM frame reader and confirm that the invalid request is not returned to application dispatch.

**Expected:** Valid request field sections and request `TE: trailers` are accepted. Uppercase/non-token names, prohibited field-value octets or edge whitespace, connection-specific fields, invalid `TE`, pseudo-header order/uniqueness/name violations, and invalid ordinary/CONNECT pseudo-header combinations produce stream 1 RST_STREAM / PROTOCOL_ERROR.

**Boundary:** Host / `:authority` consistency, authority-to-TLS/origin policy, additional trailer restrictions, and broader message semantics remain separate. This testcase covers the current first validation slice, not complete HTTP/2 field-section conformance.

### 2.6 HTTP/2 YAML schema and protocol consumption

The authoritative HTTP/2 YAML schema is defined here because this README documents the code that consumes it.

````yaml
testvector:
  - example: string                         # [mandatory] testcase
    schema: HTTP/2                          # [mandatory] "HTTP/2"
    items:
      - item: string                        # [mandatory] example label
        frame: hexstring                    # [mandatory] HTTP/2 frame/stream bytes
````

1. Read the `HTTP/2` vector entry and each `item`; the active callback consumes `item` and `frame`. Capture descriptions and direction metadata are not treated as expected decoded fields by this callback.
2. Decode `frame` from Base16 and append the resulting bytes to a `network_session` stream.
3. Pass available stream data through a `network_protocol_group` containing `http2_protocol`.
4. Pass each resulting buffer to `http2_session::consume` and record the returned status.
5. Release produced request and stream-buffer objects. This vector path does not compare expected request fields or a generated response byte sequence with YAML expectations.

## 3. Evidence

### 3.1 Source-level coverage

#### URI parsing and query values

```text
URI / request target
  -> split_url or http_request::open
  -> parse URI fields / query key-value pairs
  -> compare selected scheme, host, port, path, query and fragment
  -> compare selected query parameter values
```

**Assertion strength:** selected URI fields and values are explicitly compared. The verbose URL dump and query enumeration are diagnostics, not extra assertions.

#### Request/response parsing and composition

```text
fixed HTTP request or response text
  -> open / parse
  -> inspect method, URI, headers, status and body size
  -> compare selected expected fields
  -> assertions
```

Response composition separately checks status, content size and content type. The response parsing example checks 401 status, length, type and parsed Digest challenge parameters. Repeated field-occurrence behavior is covered by the dedicated GPT field group rather than inferred from these older examples.

#### OAuth authorization-code lifecycle

```text
registered client + exact redirect URI
  -> authorization request validates registration
  -> Network Session retains client_id / redirect_uri / state
  -> successful sign-in issues a bound, expiring code
  -> token exchange presents code + client_id + redirect_uri
  -> credential store checks binding and expiry under lock
  -> successful redemption removes the code atomically
```

**Assertion strength:** six isolated credential-store scenarios compare exact success / not-found results for matching redemption, replay, cross-client mismatch, redirect mismatch, expiry, unknown codes, and the legacy unbound-code boundary. The mismatch scenarios retry with the rightful binding to prove the rejected attempt did not consume the code. This does not test PKCE or the full token-endpoint routing/authentication contract.

#### OAuth successful token-response schema

```text
grant-specific token handler
  -> oauth2_credentials::grant(...)
  -> shared successful-response field builder
  -> access_token + token_type=Bearer + expires_in
  -> Authorization Code / Password: include issued refresh_token
  -> Client Credentials: omit refresh_token
  -> Cache-Control: no-store + Pragma: no-cache
```

**Assertion strength:** three independent handler-level cases parse the composed JSON response and assert HTTP 200, JSON content type, a non-empty access token, Bearer token type, the 3600-second `expires_in`, and both cache headers. Authorization Code and Password assert a non-empty refresh token; Client Credentials asserts that the field is absent. All cases reject the old `expire_in` spelling and the placeholder `example_parameter`. Request parsing, endpoint routing, client authentication, and OAuth error/status mapping are separate coverage.

#### Form-encoded body handling

```text
request with query parameter
  -> serialize request A
request with form-encoded body parameter
  -> serialize request B
  -> compare request streams
  -> check recovered client_id values
```

**Assertion strength:** byte/string stream equality plus selected parsed parameter checks for the supplied cases.

#### Authentication paths

```text
Basic: configured credentials + Authorization header
  -> resolver
  -> correct password => success
  -> wrong password => failure

Digest: configured algorithm + challenge/request parameters
  -> digest calculation / resolver
  -> selected positive and negative status checks
  -> unsupported OpenSSL version => not_supported
```

**Assertion strength:** selected positive/negative outcomes are checked. The dummy session is not a live socket exchange; version-gated `not_supported` is not a pass for the unsupported algorithm.

#### Authentication scheme-token case-insensitivity

The dedicated GPT group `testcase_gpt_http_authentication.cpp` checks the complete Authorization scheme token independently from credential data:

- Basic, Digest, and Bearer providers dispatch mixed-case scheme names to their configured resolvers.
- The default Bearer resolver recognizes a mixed-case scheme and looks up the token exactly as supplied.
- A differently cased Bearer token value does not match the stored token.
- A longer token such as `BearerExtra` is not accepted as the Bearer scheme.

The six scenarios use fresh dummy socket/session/request/response/provider/resolver fixtures. They do not exercise a live network exchange or expand the Basic, Digest, Bearer-token validation, or OAuth credential semantics.


#### HTTP/2 frame serialization and parse/compose

```text
constructed frame
  -> frame.write
  -> serialized bytes == expected hex
  -> frame.read(expected bytes)
  -> second frame.write
  -> first bytes == reserialized bytes
  -> assertions
```

**Assertion strength:** exact known-vector bytes and parse/compose byte equality for the listed frame examples.

#### HPACK directional and connection context isolation

`test_http2_hpack_connection_context_isolation()` in [the GPT HTTP/2 HPACK state file](../gpt/http2/testcase_gpt_http2_hpack_state.cpp) checks the connection-level compression state in both directions:

- Inbound request HEADERS are decoded with the inbound decoder table; response serialization uses the independent outbound encoder table attached to the request's response context.
- A request-only dynamic entry is deliberately repeated in a response. The test extracts the first complete HEADERS frame from the concatenated HEADERS/DATA response stream (the frame parser accepts one frame per read), then decodes it with a fresh peer response decoder to prove it does not reference the inbound-only index.
- A response-direction indexed field is decoded by the peer context, and a repeated field resolves through the shared dynamic index.
- Two streams on one HTTP/2 connection reuse the same inbound compression context.
- A single provider reuses its `http2_session` for separate `http2_protocol` objects with the same protocol ID; separate providers receive distinct session objects, and inbound/outbound dynamic entries from one provider are absent from the other.

These are in-process protocol/codec tests. The provider isolation case exercises the same extension-state allocation mechanism inherited by `network_session`; it does not create live sockets or claim end-to-end interoperability.

The same GPT file contains two independent companion scenarios:

- `test_http2_peer_settings_header_table_size()` verifies that a peer's `SETTINGS_HEADER_TABLE_SIZE` changes only the local outbound encoder capacity. It checks eviction on reduction, no inbound decoder mutation, ACK neutrality, restoration, the full 32-bit setting range, and zero capacity.
- `test_http2_hpack_size_update_across_continuation()` verifies that leading dynamic-table size updates may span HEADERS and CONTINUATION, while a size update after the first field is rejected without changing the connection table capacity.

```text
                    one HTTP/2 connection
                             |
              +--------------+--------------+
              |                             |
              v                             v
       inbound decoder                outbound encoder
       peer -> endpoint               endpoint -> peer
              ^                             ^
              |                             |
       request HEADERS              response HEADERS
              |                             |
        streams share                 streams share
        this context                  this context

peer SETTINGS_HEADER_TABLE_SIZE
              |
              +----> outbound encoder capacity only
```

Each HTTP/2 state scenario creates its own `http2_session` and `http2_protocol`. The two-stream case deliberately shares one connection context within that scenario; no state is carried from another testcase.

#### HTTP/2 YAML vector consumption

```text
testvector_http2.yml
  -> schema "HTTP/2"
  -> item.frame -> Base16 decode
  -> network_session stream
  -> network_protocol_group(http2_protocol)
  -> http2_session::consume(buffer)
  -> record returned status
  -> release request/buffer objects
```

**Assertion strength:** records protocol/session consume status. It does not compare the capture's descriptive `comments` or `dir` fields with decoded output, and it does not assert expected request fields or response bytes.

### 3.2 Documentation and verification status

The latest available aggregate report for the parent `net` group is linked from [Test Report Snapshot](../../test-report-status.md): **Revision 1104 · MinGW64/GCC · CTest**, with 268 pass, 1 expt, 0 fail, 0 skip and 0 triv for the whole group. No separate HTTP-only count is available, and the report does not independently identify the tested source commit.

This documentation update did not execute tests.

## 4. Relationships

- [HPACK testcases](../hpack/README.md) — header encoding used by HTTP/2 HEADERS/CONTINUATION examples.
- [QPACK testcases](../qpack/README.md) — HTTP/3 header compression, a distinct codec/protocol layer.
- [Network testcase group](../README.md) — shared registration and aggregate report context.
- [Network SDK](../../../../sdk/net/README.md) — implementation area.

## 5. References

- `testcase_http.cpp`
- `testcase_http2_frame.cpp` — basic HTTP/2 frame compose/read byte comparisons.
- `../gpt/http2/testcase_gpt_http2_hpack_state.cpp` — directional connection tables, peer SETTINGS_HEADER_TABLE_SIZE, and HPACK size-update placement across CONTINUATION.
- `testvector_http2.cpp` and `testvector_http2.yml`
- RFC 7540 — HTTP/2.
- [Test Report Snapshot](../../test-report-status.md)


#### Repeated HTTP field occurrences and field-specific consumption

```text
HTTP/1.1 request/response parser ─┐
HTTP/2 HEADERS / CONTINUATION ────┼─> http_header.append(name, value)
HTTP/2 PUSH_PROMISE ──────────────┘
  -> get_all(): preserve each raw occurrence
  -> get_list_value(): combine list-valued fields with comma-space
  -> HTTP/2 Cookie accessor: combine with semicolon-space
  -> singleton consumers: reject ambiguous repeated Content-Type / Authorization
  -> get_headers(): serialize each occurrence in original order
```

**Assertion strength:** ten field-occurrence/consumption scenarios check direct occurrence order, HTTP/1.1 request and response parsing, separate Set-Cookie lines, singleton Content-Type form-decoding behavior, repeated Authorization rejection, stacked Content-Encoding decoding order, HTTP/2 HEADERS/CONTINUATION preservation and Cookie combination, PUSH_PROMISE field-block encode/decode, and HTTP/2 response Set-Cookie serialization. Two additional malformed-HPACK checks cover truncated-literal cursor rollback and HTTP/2 decode-error propagation. The HTTP/2 session's HEADERS, CONTINUATION, and PUSH_PROMISE callbacks append decoded field occurrences to the shared model. The cases do not claim full HTTP/2 field-section validation or frame sequencing conformance.


#### HTTP/1.1 Accept-Encoding negotiation

```text
HTTP/1.1 request
  Accept-Encoding field lines
       |
       v
http_request::open()
       |
       v
http_response::get_response()
       |
       +-- configured coding availability
       +-- explicit coding qvalue / wildcard
       +-- identity acceptability
       +-- highest qvalue and deterministic tie
       |
       v
Content-Encoding + encoded body
or identity body / 406 with no acceptable representation
```

**Scenario / Action / Expected**

| Scenario | Action | Expected |
|---|---|---|
| Explicit qvalue | Set different gzip and deflate qvalues | Select the highest acceptable coding |
| Equal qvalue | Give gzip, deflate and identity the same qvalue | Preserve the deterministic deflate-before-gzip compression tie order |
| qvalue zero | Set a supported coding to `q=0` | Do not select that coding |
| Wildcard | Set `*` and an explicit coding override | Apply wildcard only to unlisted codings |
| Identity | Omit identity or explicitly set its qvalue | Apply the default or explicit identity preference |
| No acceptable representation | Refuse identity and every configured coding | Return an empty 406 response |
| Field aggregation | Send repeated Accept-Encoding lines | Combine list values before negotiation |
| Invalid qvalue | Supply a qvalue outside the 0–1 / three-digit grammar | Do not enable compression from the malformed value |
| Empty / absent field | Send an empty field or omit the field | Prefer identity |

The regression decodes generated responses through `http_response::open()` and checks both the selected Content-Encoding and the recovered body. The fixture configures `deflate, gzip` through `http_server_builder::allow_content_encoding()` without opening a listener. The HTTP/2 negotiation path, `Vary: Accept-Encoding`, and independent-client interoperability are not covered by this testcase; they remain separate boundaries.

#### HTTP/2 Accept-Encoding negotiation

```text
HTTP/2 request HEADERS
  accept-encoding field occurrences
       |
       v
http_response::get_response_h2()
       |
       +-- qvalue / wildcard / identity selection
       +-- configured deflate / gzip candidates
       +-- 406 when no representation is acceptable
       |
       v
HPACK HEADERS + optional DATA
```

**Scenario / Action / Expected**

| Scenario | Action | Expected |
|---|---|---|
| Explicit qvalue | Give gzip and deflate different qvalues | Select the higher-quality configured coding |
| qvalue zero | Set a supported coding to `q=0` | Do not select that coding |
| Equal qvalue | Give gzip, deflate and identity equal qvalues | Preserve deflate-before-gzip compression tie order |
| Wildcard | Set `*` with an explicit coding override | Apply wildcard only to unlisted codings |
| Identity | Omit identity or explicitly set its qvalue | Apply default or explicit identity preference |
| No acceptable representation | Refuse identity and every configured coding | Return 406, end on HEADERS, and emit no DATA frame |
| Repeated field lines | Append multiple Accept-Encoding occurrences | Combine values before negotiation |
| Invalid qvalue | Supply an invalid or over-precision qvalue | Do not enable compression from the malformed value |
| Unsupported coding | Offer a coding outside the configured deflate/gzip set | Retain the acceptable identity representation |

The regression creates an HTTP/2 request model, routes it through an in-memory HTTP server, serializes the response with the production HPACK encoder, decodes the HEADERS block with the production frame reader, and inflates selected gzip/deflate DATA with the production zlib decoder. The fixture uses the existing testcase translation unit and the Network testcase umbrella header. HTTP/1.1 negotiation is covered separately above; Vary metadata and server-push request context remain separate.