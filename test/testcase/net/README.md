## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1150                    │
│ Source Basis Revision: 1150                  │
│ Documented with GPT-6                        │
│ — testcase inputs, procedures & verification │
└──────────────────────────────────────────────┘
```

# Network Testcases

## 1. What

`test/testcase/net/` is the network testcase group. Its entry point, `sample.cpp`, registers separate tests for IP address ACLs, HPACK/Huffman and RFC 7541 behavior, HTTP URI/request/response handling, the focused HTTP/1.x framing regressions in `gpt/`, HTTP/2 frame handling, and QPACK/RFC 9204 behavior. The directory is not one end-to-end network interoperability test: each child test exercises a narrower API or vector path.

The YAML-backed paths use two distinct models:

- **HPACK:** a compressed header block is input; the decoded header name/value multimap is compared with the vector's expected `keyvalue` map. A shared dynamic table carries state across items.
- **HTTP/2:** a serialized frame byte sequence is input to a stream/protocol/session consumption path; the testcase checks the returned processing status. This path does not compare a generated response frame or decoded request fields against a YAML expected-value map.

The group also includes tests that do not use these YAML schemas, such as the explicit RFC 7541 known-answer examples, HTTP/2 frame compose/read checks, HTTP/2 inbound request-message assembly in the GPT group, ACL decisions, and QPACK examples.

## 2. How

### 2.1 Test dispatch and build inputs

1. The network testcase entry point in `sample.cpp` creates the shared command-line and testcase harness.
2. After the one-time HPACK Huffman/encoder initialization checks, the entry point dispatches tests in this source order: `testcase_acl()`; `testcase_huffman()`; `testcase_rfc7541()`; `testcase_testvector_hpack()`; `testcase_http()`; `testcase_http2_frame()`; `testcase_http2_push_promise()`; `testcase_http2_session()`; `testcase_testvector_http2()`; `testcase_rfc9204()`; `testcase_capacity()`; `testcase_qpack_stream()`; and `testcase_gpt()`. This is the registration/execution order in `sample.cpp`, not a dependency chain between the test functions.
3. The network testcase CMake configuration collects sources from `basic/`, `hpack/`, `http/`, `gpt/`, and `qpack/`, copies YAML data into the test build directory, and registers the `net` test target.
4. YAML-driven tests depend on the relevant vector files being available in the build's testcase data location. Their actual data interpretation and assertions are described in the owning subdirectory README.

### 2.2 YAML vector formats

The group has two YAML vector formats. Their full schema examples and test-specific consumption procedures are maintained in the README for the code that consumes them, avoiding duplicate schema definitions here.

- **HPACK:** `testvector_hpack.cpp` consumes `item`, Base16-encoded `hpack`, and expected `keyvalue` fields. See [HPACK testcases](hpack/README.md) for the authoritative schema and numbered decode procedure. The expected decoded multimap is compared with the actual decoded header map. The dynamic table is shared across the item loop, so vector order and state transitions matter.
- **HTTP/2:** `testvector_http2.cpp` consumes `item` and Base16-encoded `frame` bytes. See [HTTP testcases](http/README.md) for the authoritative schema and numbered protocol-consumption procedure. The callback records the HTTP/2 session consume status; it does not compare expected request fields or response bytes from the YAML.

### 2.3 Other testcase procedures

The remaining tests use inputs constructed directly in C++ rather than these two YAML schemas.

- **HPACK Huffman:** each RFC sample is encoded and compared with fixed hexadecimal bytes; the result is decoded and checked for success and equality with the original sample.
- **RFC 7541:** integer and header representations are checked against selected fixed encodings, decoded values, and dynamic-table state. The exact assertions vary by example.
- **HTTP GPT regressions (`gpt/`):** the dispatcher runs thirteen isolated groups: 53 HTTP/1.x protocol-framing/parser vectors plus six `network_stream` integration cases; thirty-four HTTP/1.x request/response continuation-line cases (twelve semantic cases per parser plus ten framing-boundary checks); six isolated HTTP/1.1 Basic/Digest/Bearer scheme-token cases; sixteen isolated Bearer syntax/challenge scenarios; four independent HTTP/1.1 Digest request-target binding cases (positive target match, missing URI, path mismatch, and query mismatch); fourteen independent Digest cnonce/nonce-count directive cases (valid qop, missing/empty cnonce, missing/malformed nc, -sess cnonce with no qop, and RFC 2069 no-qop compatibility); six isolated OAuth authorization-code cases (client and redirect binding, mismatch rejection, single-use redemption, expiry, unknown code, and unbound-code rejection); three isolated successful OAuth token-response schema cases (Authorization Code, Password, and Client Credentials field sets, token type, lifetime name, cache headers, and refresh-token presence); seventeen direct HTTP response-body semantic cases; ten HTTP/2 inbound request-assembly scenarios; fourteen live HTTP-server connection cases, including a Basic-authentication challenge / credential-retry loopback; eight synchronous HTTP client loopback scenarios, including raw escaped request-target preservation during composition and omission of URI fragments from origin-form request-targets; and two direct Net transport shutdown cases plus one generic `network_session` partial stream-send case. The live HTTP-server group also forces a short 100-control write and verifies peer closure with zero application dispatch. Protocol-framing vectors use fresh `http_protocol` and `basic_stream` instances to check API return code, protocol state, and message byte count, including request-method/status-aware no-content boundaries for HEAD, 1xx, 204, 304, and successful 2xx CONNECT responses, plus Expect: 100-continue header/body timing and 417 rejection; unsuccessful CONNECT responses retain ordinary body framing. Response-body cases are in a separate source file and use fresh `http_response` objects to verify chunk de-framing, error propagation, and no-content semantics. The HTTP/2 request-assembly group uses a fresh `http2_session` per scenario to verify Content-Length accounting, DATA padding exclusion, stream-scoped PROTOCOL_ERROR handling, and separate trailer storage. The CONNECT cases verify only the HTTP response boundary/body semantics, not raw tunnel-stream handoff. The chunked-pipeline integration checks that the next request remains a separate message, the TE+CL integration checks close-after-write propagation and pipelined-input discard, and the Expect control-output regression checks buffer-clear/write error propagation without losing pending response bytes or the close action. Each client scenario creates its own callback state, adapter, listener, server, and client; keep-alive reuse and explicit reconnect are tested as intentional two-request procedures within their own isolated cases. Live server and transport cases likewise own their scenario-specific adapters, listeners, servers, clients, and callback state. See [HTTP GPT testcases](gpt/README.md) for the simple-to-complex scenario order, per-case isolation, authentication-scheme, Bearer syntax/challenge, Digest URI-binding, OAuth authorization-code lifecycle, and OAuth token-response schema diagrams, study matrices, and evidence boundaries.
- **HTTP/2 frame compose/read:** constructed frames are serialized and compared with expected hexadecimal vectors; the expected bytes are parsed into a second frame and reserialized for a byte-equality check. Examples include SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY, and ALTSVC.
- **HTTP/2 PUSH_PROMISE frame decoding:** an isolated frame-level case uses `http_header::append()` and `get_headers()` to encode repeated promised-request fields, serializes a server-to-client PUSH_PROMISE frame, then parses and HPACK-decodes it to check occurrence count and order. This is generic frame/field-block verification, not a client-role session test.
- **HTTP/2 session:** separate server-session cases verify repeated field lines in HEADERS and CONTINUATION, preserve occurrence order, and check HTTP/2 Cookie combination. A client-originated PUSH_PROMISE is rejected with GOAWAY/PROTOCOL_ERROR and no application dispatch. The GPT request-assembly group separately checks Content-Length across zero/one/multiple DATA frames, padding exclusion, short/long body rejection with RST_STREAM/PROTOCOL_ERROR, connection usability after a stream reset, and trailer-field separation. The dispatch order is deliberately simple-to-complex: frame encoding, frame-level field decoding, server-session field semantics, request-message assembly, then capture-vector consumption. Each case owns its own HPACK tables, frame objects, and session state. See [HTTP testcases](http/README.md) for the scenario order and protocol-role boundary.
- **ACL:** address, CIDR, and range rules are evaluated in whitelist and blacklist modes against expected booleans. IPv6 execution depends on `SUPPORT_IPV6`.
- **QPACK:** RFC 9204 examples and capacity/stream tests check selected encoded bytes, decoded fields, dynamic-table state, eviction events, and stream-processing status. These are codec-layer checks, not a live QUIC/HTTP/3 transaction.

## 3. Evidence

### 3.1 Source-level coverage

The diagrams below trace the principal source verification paths. They intentionally distinguish exact data comparisons from status-only checks and from diagnostic output.

#### HPACK YAML vector — decoded header-map equality

```text
testvector_hpack.yml
  -> yaml_testcase dispatch: schema "HPACK"
  -> item.hpack
  -> Base16 decode
  -> item.keyvalue -> expected multimap
  -> shared hpack_dynamic_table
  -> hpack_encoder::decode_header (repeat until block consumed)
  -> commit dynamic-table state after each header
  -> actual decoded multimap == expected multimap
  -> _test_case.assert
```

**Assertion strength:** exact equality of the decoded header name/value multimap. Dynamic-table state is carried across vector items and dumped for diagnostics, but the YAML callback does not independently compare a complete expected dynamic-table snapshot.

#### HTTP/2 YAML vector — protocol-consumption status

```text
testvector_http2.yml
  -> yaml_testcase dispatch: schema "HTTP/2"
  -> item.frame
  -> Base16 decode
  -> network_session stream.produce
  -> network_session.consume(protocol_group: http2_protocol)
  -> each network_stream_data buffer
  -> http2_session::consume
  -> _test_case.test(return status)
  -> release produced request/buffer objects
```

**Assertion strength:** records the return status from `http2_session::consume`. The YAML path does not compare a generated response against an expected byte vector, does not assert expected decoded request fields, and does not use the YAML `dir` field as a direction-specific assertion.

#### HPACK Huffman known-answer and round-trip path

```text
RFC sample string + expected hex
  -> Huffman encode
  -> encoded bytes == expected bytes
  -> Huffman decode
  -> decode status == success
  -> decoded bytes == original sample bytes
  -> assertions
```

**Assertion strength:** both a fixed expected encoding and successful decode with exact original-byte equality are checked.

#### RFC 7541 integer/header representation path

```text
integer/header input + RFC expected hex
  -> encode integer or header
  -> encoded bytes == expected hex
  -> decode representation/header
  -> decoded integer or name/value == expected input
  -> selected dynamic-table entry count/size assertions
  -> where exercised, encoder table == decoder table
```

**Assertion strength:** exact known-answer byte comparisons and selected decoded-value/table-state assertions. The assertion set varies by RFC example; do not assume every example checks every state property.

#### HTTP/2 frame compose/read path

```text
constructed frame object
  -> frame.write
  -> serialized bytes == expected hex
  -> frame.read(expected bytes)
  -> second frame.write
  -> first serialized bytes == second serialized bytes
  -> assertions
```

**Assertion strength:** full serialized-byte equality against a known vector plus byte equality after parse/compose. This applies to the explicit frame examples in `testcase_http2_frame.cpp`, not every possible frame type or malformed input.

#### HTTP/2 PUSH_PROMISE field-block path

```text
promised-request http_header
  -> append repeated field lines
  -> get_headers() preserves field-line order
  -> write_compressed_header() / frame.write
  -> server-to-client PUSH_PROMISE frame
  -> frame.read / read_compressed_header
  -> assert repeated values and original order
```

**Assertion strength:** verifies generic frame parsing and HPACK field-block decoding for repeated fields. It does not verify a client-role HTTP/2 session, nor does it contradict the server-session rule that rejects client-originated PUSH_PROMISE frames.

#### ACL decision path

```text
address/CIDR/range rules
  -> choose whitelist or blacklist mode
  -> ipaddr_acl::determine(address)
  -> returned decision == expected boolean
  -> testcase result
```

**Assertion strength:** explicit decision checks for the source's selected addresses and rule combinations. This is not OS firewall enforcement. IPv6 assertions are conditional on `SUPPORT_IPV6`.

#### QPACK capacity and RFC vector paths

```text
capacity / RFC 9204 test input
  -> qpack encoder, dynamic table, or stream decoder
  -> encoded bytes and/or decoded fields
  -> selected table capacity/size/entry and eviction checks
  -> testcase assertions
```

**Assertion strength:** QPACK sources include concrete encoded-byte and state assertions in the capacity/RFC paths; stream cases should be described according to their individual checks. These tests do not establish full QUIC transport or HTTP/3 interoperability.

### 3.2 Documentation and verification boundary

This guide describes the testcase organization, the assertions visible in the source, and the limits of those assertions. It is not a runtime verification log: current test counters, exact tested commits, and user-reported execution results are maintained in the private project records, not duplicated in this study guide.

The historical [Test Report Snapshot](../test-report-status.md) is retained as a separate source-tree artifact. It describes only the supplied Revision 1104 MinGW64/GCC report context; its report files do not identify an exact tested source commit or independently establish the current state of this testcase group. Do not use it as evidence for later source revisions.

The source-level diagrams describe inspected assertions; GPT did not build or execute tests. The scenario descriptions above establish what each testcase checks, not that a particular build or test run has passed.

## 4. Relationships

- `test/testcase/net/sample.cpp` — shared entry point and testcase dispatch.
- `test/testcase/net/hpack/testvector_hpack.cpp` and `testvector_hpack.yml` — HPACK YAML consumer and vectors.
- `test/testcase/net/hpack/testcase_huffman.cpp` — Huffman known-answer and round-trip checks.
- `test/testcase/net/hpack/testcase_rfc7541.cpp` — RFC 7541 integer/header and dynamic-table assertions.
- `test/testcase/net/http/testvector_http2.cpp` and `testvector_http2.yml` — HTTP/2 YAML protocol-consumption path.
- `test/testcase/net/http/testcase_http2_frame.cpp` — frame compose/read byte comparisons.
- `test/testcase/net/http/testcase_http2_push_promise.cpp` — frame-level PUSH_PROMISE HPACK field-block decoding.
- `test/testcase/net/http/testcase_http2_session.cpp` — server-side field accumulation and PUSH_PROMISE sender-role validation.
- `test/testcase/net/qpack/` — RFC 9204, capacity, and stream test sources.
- [Test Report Snapshot](../test-report-status.md) — aggregate runtime report and provenance limits.
- [HTTP GPT testcase scenarios](gpt/README.md) — framing, legacy request/response header unfolding and framing-boundary consistency, response semantics, live HTTP connection, and selected Net transport groups; scenario order, per-case isolation, and evidence limits.

## 5. References
