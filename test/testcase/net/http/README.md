## Publication

```text
hotplace source tree
Edition 2 · Revision 1150
Source base : Revision 1150
Documented with GPT-6
```

# HTTP Testcases

## 1. What

`test/testcase/net/http/` covers HTTP URI parsing, HTTP/1.1 request/response field handling, authentication helpers, and a separate set of HTTP/2 frame/session tests. These are source-level component tests and supplied capture-vector processing; they are not a live socket-level HTTP/2 interoperability suite. The separate [HTTP GPT testcase group](../gpt/README.md) contains focused HTTP/1.x message-framing and network-stream regressions. HTTP/1.1 field semantics and HTTP/2 frame behavior remain distinct testcase groups.

| Source | Role |
|---|---|
| `testcase_http.cpp` | URI/query parsing, HTTP/1.1 repeated field lines, request/response fields, form-encoded body parameters, URL unescaping, Basic/Digest credential flows, and duplicate Authorization rejection |
| `../gpt/testcase_gpt_http_authentication.cpp` | Six isolated Basic/Digest/Bearer scheme-token cases, including mixed-case matching, default Bearer credential lookup, exact token-value matching, and whole-token rejection |
| `../gpt/testcase_gpt_http_bearer_syntax.cpp` | Sixteen isolated RFC 6750 Bearer syntax/challenge cases, including valid b64token, malformed credential rejection, invalid-token and invalid-request challenges, callback-rejection fallback, repeated Authorization rejection, and application-supplied insufficient-scope response preservation |
| `../gpt/testcase_gpt_http_digest_uri.cpp` | Four isolated HTTP/1.1 Digest URI-binding scenarios; verifies that the Authorization `uri` identifies the same request target before A2 digest acceptance |
| `../gpt/testcase_gpt_http_oauth_authorization_code.cpp` | Six isolated OAuth 2.0 authorization-code storage cases; verifies client/redirect binding, single-use redemption, expiry, unknown-code rejection, and rejection of unbound codes |
| `testcase_http2_frame.cpp` | Known-answer HTTP/2 frame composition/parse comparisons |
| `testcase_http2_push_promise.cpp` | Frame-level PUSH_PROMISE parsing and repeated HPACK field preservation |
| `testcase_http2_session.cpp` | Server-side HEADERS/CONTINUATION repeated-field accumulation, Content-Type cardinality for form-body interpretation, raw/parsed URI query-state replacement, HTTP/2 response Set-Cookie serialization, and rejection of client-sent PUSH_PROMISE |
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
4. For form-encoded-body cases, construct requests using query parameters and body parameters, serialize the requests, compare the resulting request streams, and check the recovered `client_id` values.
5. Run the URL-unescaping cases and compare the selected decoded URL values. These cases cover the supplied examples rather than every HTTP grammar branch.

### 2.3 Basic and Digest authentication examples

1. Mixed-case authentication scheme matching is tested in the dedicated [GPT authentication group](../gpt/README.md#http-authentication-scheme-tokens--case-insensitive-provider-dispatch). That group verifies Basic, Digest and Bearer provider dispatch, the default Bearer lookup path, exact credential-value matching, and rejection of a longer scheme token. The adjacent [Bearer syntax group](../gpt/README.md#http-bearer-credential-syntax-and-challenge-policy) checks the complete RFC 6750 credential value and challenge behavior.
2. For Basic authentication, configure the credential resolver and use the dummy TCP socket/session setup; the test does not establish a real network exchange.
3. Construct the Authorization header and submit the correct password, then assert success.
4. Submit the incorrect password and assert failure.
5. For the legacy Digest calculation cases, provide the selected algorithm and challenge/request parameters, then run the digest calculation or resolver path and check the explicit positive or negative outcome.
6. The separate GPT Digest URI-binding group verifies the Authorization `uri` against the actual request target before accepting a valid response; its four cases and evidence boundary are documented in [HTTP GPT testcases](../gpt/README.md#http11-digest-uri-binding--authorization-target-versus-request-line-target).
7. Review the dedicated [OAuth authorization-code group](../gpt/README.md#oauth-20-authorization-code-binding-and-single-use-redemption): it exercises a fresh credential store per case, exact client/redirect matching, failed-mismatch non-consumption, replay rejection, and expiry.
7. If the configured OpenSSL version is below the required minimum, the test records not_supported; that branch is not successful verification of the unsupported algorithm. Verbose intermediate calculations are diagnostic output.

### 2.4 HTTP/1.1 repeated field lines

1. Parse an HTTP/1.1 request containing repeated field lines and inspect every occurrence through get_all().
2. For fields whose definitions permit comma-list recombination, use get_list_value() to combine occurrences in their original order. The HTTP/1.1 response path uses this for Accept-Encoding negotiation.
3. Verify that repeated Transfer-Encoding lines are combined in wire order by request/response parsing; unsupported coding chains remain rejected rather than being truncated to the first line.
4. Verify that repeated Content-Type values do not trigger form-body interpretation, and that built-in authentication rejects duplicate Authorization fields rather than authenticating only the first value.
5. Parse an HTTP/1.1 response containing multiple Set-Cookie field lines and verify that each occurrence remains independently available and in order; do not combine these values with commas.
6. Supply repeated request and response field lines whose names differ only in ASCII letter case; verify they resolve to one logical field and preserve occurrence order and multiplicity. The Set-Cookie response roundtrip deliberately mixes `Set-Cookie` and `set-cookie` spellings, then serializes and reparses the response to prove that both values remain separate. Serialize interleaved field names and parse them again; verify repeated field lines retain their occurrence order, including the separator between empty list occurrences.

### 2.5 HTTP/2 frame compose/read

1. Construct the first HTTP/2 frame and supply the expected serialized bytes as a hexadecimal vector.
2. Call `do_test_http2_frame(frame1, frame2, text, expect)` to serialize the constructed frame.
3. Compare the complete serialized byte sequence with the expected hex vector.
4. Read the expected bytes into the second frame, serialize that frame, and compare the first serialized buffer with the reserialized buffer.
5. Repeat for the provided SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY, and ALTSVC examples. HEADERS/CONTINUATION examples prepare their header payloads through HPACK.

### 2.6 HTTP/2 PUSH_PROMISE field-block decoding and server-session sender-role validation

PUSH_PROMISE has two separate verification boundaries. The frame class can parse a server-to-client PUSH_PROMISE and decode its promised-request HPACK field block. The server-side session, by contrast, receives client-originated frames and must reject a client-sent PUSH_PROMISE. The frame-level test does not claim that the server session accepts inbound PUSH_PROMISE or that a client-role session is implemented.

1. For the frame-level case, populate a promised-request `http_header` with two `x-repeat` occurrences using `append()`; encode it through `write_compressed_header()`, serialize a PUSH_PROMISE frame, and parse it with an independent HPACK dynamic table.
2. Decode the parsed frame's compressed field block through `read_compressed_header()`; verify both values remain available and in their original occurrence order. This exercises the header collection, ordered field-line serialization, HPACK encoding, frame parsing, and HPACK decoding path.
3. For server-session HEADERS, encode two `x-repeat` field lines and two Cookie field lines in one HPACK block.
4. Verify `get_all()` returns both values in original occurrence order. Verify the HTTP/2 Cookie accessor combines the source values with `"; "` while `get_all()` still exposes both source lines.
5. For CONTINUATION, split the HPACK field block across HEADERS and CONTINUATION frames and verify the two repeated values survive block accumulation in order.
6. Treat client-to-server PUSH_PROMISE as a negative sender-role case: the server session must emit GOAWAY with PROTOCOL_ERROR, publish no application request, and retire the connection after the GOAWAY write.

```text
promised-request http_header
             |
             v
     append(field, value)
             |
             v
      get_headers()
             |
             v
 write_compressed_header()
             |
             v
 server-to-client PUSH_PROMISE
             |
             v
 http2_frame_push_promise::read
             |
             v
   read_compressed_header()
             |
             v
   ordered repeated field lines

client-to-server HEADERS / CONTINUATION
             |
             v
    HPACK field occurrences
             |
             v
    http_header::append()
             |
             v
    get_all(name) -> ordered values
             |
             +--> Cookie accessor -> "; " combination

client-to-server PUSH_PROMISE
             |
             v
    reject before HPACK decode
             |
             v
    GOAWAY(PROTOCOL_ERROR)
             |
             v
    close after GOAWAY write; no request dispatch
```

The frame-level PUSH_PROMISE test verifies ordered `http_header` field serialization, HPACK encoding, generic frame parsing, and HPACK field-block decoding; it is not a client-side HTTP/2 session test. The server-side session does not claim to implement client-side push reception. Its negative test asserts the GOAWAY bytes and that no application request is published; it does not open a live socket. The network callback's close-after-write flag and the network-server consumer loop are the separate source path that retires the connection after sending GOAWAY.

The same HTTP/2 session group also verifies field-specific consumption after repeated field lines have been decoded. A single `Content-Type: application/x-www-form-urlencoded` enables form-body query interpretation; when a second `Content-Type` occurrence is present, both field lines and the body remain available but the body is not reinterpreted as form parameters. The associated URI regression also checks that `set_query()` synchronizes the raw query string with parsed key/value state and replaces stale parameters. The HTTP/2 response path serializes repeated `Set-Cookie` fields as separate HPACK field occurrences and verifies their order after decoding. Outgoing HTTP/2 response negotiation reads repeated `Accept-Encoding` occurrences through the list-value accessor; qvalue, wildcard and identity negotiation remain a separate content-negotiation scope.

### 2.7 HTTP/2 YAML schema and protocol consumption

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

Response composition separately checks status, content size and content type. The response parsing example checks 401 status, length, type and parsed Digest challenge parameters; it does not assert every possible HTTP header or grammar branch.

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
Basic / Digest / Bearer: mixed-case Authorization scheme token
  -> provider dispatch
  -> configured resolver callback invoked

Bearer: mixed-case scheme + registered access token
  -> default resolver token extraction
  -> credential-store verification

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

The OAuth authorization-code group uses a separate credential-store path:

```text
authorization request
  -> validate registered client + redirect URI
  -> preserve client_id / redirect_uri in session
  -> successful sign-in issues a bound code
  -> token exchange submits code + client_id + redirect_uri
  -> expiry and exact binding check
  -> atomically consume code once
  -> grant tokens
```

Its six isolated cases verify the store's binding and consumption contract. They do not execute a browser authorization flow or a live token-endpoint request; the provider's session handoff and token-handler integration are source-reviewed separately. PKCE, duplicate-parameter handling, token response semantics, and invalid-redirect error handling remain separate findings.

#### HTTP/1.1 repeated field lines

```text
HTTP/1.1 request / response text
  -> http_request::open / http_response::open
  -> append each field occurrence
  -> get_all(field-name)
  -> get_list_value() for fields with comma-list semantics
  -> verify occurrence count, combination order and serialization order
```

**Assertion strength:** repeated-field concerns use separate named testcase boundaries. Request fields are parsed, enumerated, serialized and reparsed; multiple Set-Cookie response lines are independently enumerated and survive response serialization/reparse. Direct interleaved serialization verifies global field-line order, and an empty list occurrence verifies comma separation. Accept-Encoding and Transfer-Encoding occurrences are combined in order where list semantics apply. Repeated Content-Type values do not trigger form decoding, and duplicate Authorization values do not authenticate. A separate mixed-case field-name case verifies that repeated field occurrences differing only by ASCII case are grouped and remain ordered. This does not establish all field-specific validation, Accept-Encoding qvalue/wildcard/identity negotiation, or HTTP framing behavior.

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

The PUSH_PROMISE frame-level case parses a server-to-client frame and decodes its HPACK field block, asserting that repeated `x-repeat` occurrences and their order survive the generic frame decoder. It does not run a client-role HTTP/2 session. Separately, the server-session tests verify repeated `x-repeat` values in inbound HEADERS and CONTINUATION through `get_all()`, and the HEADERS case verifies that Cookie source lines remain independently available while the HTTP/2 accessor combines them with `; `. A client-originated PUSH_PROMISE is rejected before HPACK field-block decoding: the server emits a GOAWAY frame with the highest previously processed request stream ID and PROTOCOL_ERROR, does not publish an application request, and marks the network session for closure after the GOAWAY write.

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
- [HTTP GPT testcase scenarios](../gpt/README.md) — separate HTTP/1.x framing parser and network-stream regression cases.
- [Network SDK](../../../../sdk/net/README.md) — implementation area.

## 5. References

- `testcase_http.cpp`
- `testcase_http2_frame.cpp`
- `testcase_http2_push_promise.cpp`
- `testcase_http2_session.cpp`
- `testvector_http2.cpp` and `testvector_http2.yml`
- RFC 7540 — HTTP/2.
- [Test Report Snapshot](../../test-report-status.md)
