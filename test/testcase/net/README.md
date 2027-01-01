## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1166                    │
│ Source base : Revision 1166                  │
│ Documented with GPT-6                        │
│ — testcase inputs, procedures & verification │
└──────────────────────────────────────────────┘
```

# Network Testcases

## 1. What

`test/testcase/net/` is the network testcase group. Its entry point, `sample.cpp`, registers separate tests for IP address ACLs, network Session reference lifetime, HPACK/Huffman and RFC 7541 behavior, RFC 9112 HTTP/1.1 message framing, HTTP/2 parsing, frame handling, inbound request message assembly, and QPACK/RFC 9204 behavior. The directory is not one end-to-end network interoperability test: each child test exercises a narrower API or vector path.

The YAML-backed paths use two distinct models:

- **HPACK:** a compressed header block is input; the decoded header name/value multimap is compared with the vector's expected `keyvalue` map. A shared dynamic table carries state across items.
- **HTTP/2:** a serialized frame byte sequence is input to a stream/protocol/session consumption path; the testcase checks the returned processing status. This path does not compare a generated response frame or decoded request fields against a YAML expected-value map.

The group also includes tests that do not use these YAML schemas, such as the explicit RFC 7541 known-answer examples, HTTP/2 frame compose/read, malformed frame-body decode propagation, HPACK-backed flow-control response fixtures and SETTINGS role/value checks, inbound HTTP/2 request authority, Content-Length, and trailer regressions, repeated HTTP field-occurrence and field-specific-consumption regressions, ACL decisions, and QPACK examples.

## 2. How

### 2.1 Test dispatch and build inputs

1. The Network testcase entry point in `sample.cpp` initializes the shared command-line and testcase harness. The shared GPT scenarios are grouped by Session lifetime, Protocol input, Send progression, Network Server lifecycle, Multiplexer lifecycle, Worker lifecycle, and retryable close. Linux and Windows backend-specific tests are dispatched separately.
2. The current GPT dispatch order is:
   - `testcase_network_session_lifetime()`
   - `testcase_network_session_protocol()`
   - `testcase_network_session_send()`
   - `testcase_network_server_lifecycle()`
   - `testcase_network_multiplexer_lifecycle()`
   - `testcase_network_server_worker_lifecycle()`
   - `testcase_network_server_close_retry()`
   - Windows: `testcase_network_session_iocp_lifetime()`
   - Linux: `testcase_network_epoll_fd_reuse()`
3. The remaining Network target groups include ACL, Huffman/RFC 7541, HPACK vectors, HTTP/1.1 framing, HTTP/2 frames/vectors, and QPACK/RFC 9204. HTTP/1.1 client/server loopback is kept separate from message framing and semantic body processing.
5. The Network GPT study guide at [`gpt/README.md`](gpt/README.md) documents each lifecycle group, its scenario order, ownership boundaries, and the Network Server flow diagram. TLS Adapter and TLS-Accept tests are owned by the TLS testcase target and documented in [TLS testcases](../tls/README.md).
6. YAML-driven tests depend on the relevant vector files being available in the build's testcase data location. Their actual data interpretation and assertions are described in the owning subdirectory README.

### 2.2 YAML vector formats

The group has two YAML vector formats. Their full schema examples and test-specific consumption procedures are maintained in the README for the code that consumes them, avoiding duplicate schema definitions here.

- **HPACK:** `testvector_hpack.cpp` consumes `item`, Base16-encoded `hpack`, and expected `keyvalue` fields. See [HPACK testcases](hpack/README.md) for the authoritative schema and numbered decode procedure. The expected decoded multimap is compared with the actual decoded header map. The dynamic table is shared across the item loop, so vector order and state transitions matter.
- **HTTP/2:** `testvector_http2.cpp` consumes `item` and Base16-encoded `frame` bytes. See [HTTP testcases](http/README.md) for the authoritative schema and numbered protocol-consumption procedure. The callback records the HTTP/2 session consume status; it does not compare expected request fields or response bytes from the YAML.

### 2.3 Other testcase procedures

The remaining tests use inputs constructed directly in C++ rather than these two YAML schemas.

- **Network Session lifetime:** `testcase_network_session_lifetime()` in `gpt/session/testcase_network_session_lifetime.cpp` uses the real `network_session_manager`, `network_session`, and shared-reference queue with a lightweight `server_socket` test double. It verifies manager lookup and callback-retention references on both platforms. A separate Windows-only `testcase_network_session_iocp_lifetime()` dispatches `gpt/windows/testcase_network_iocp_lifetime.cpp`, which uses loopback TCP and UDP sockets to verify that `WSARecv` and `WSARecvFrom` pending operations pin the Session until successful completion or socket-close cancellation completion is consumed. The manager test also checks that an already-acquired lookup reference cannot initiate producer or send work after retirement, that lookups and retirement serialize correctly when started concurrently, and that duplicate retirement cannot transfer the manager reference twice. The retirement diagram in `gpt/session/testcase_network_session_lifetime.cpp` distinguishes the Session object's reference lifetime from the accepted transport-context lifetime; an outstanding IOCP receive delays adapter-context destruction only until its completion is consumed.

- **Network Server and Session lifecycle:** the responsibilities are split across the GPT groups rather than combined in the Session lifetime translation unit. `testcase_network_session_lifetime()` covers manager references, retirement, Protocol Session object ownership, and UDP/DTLS Peer lifetime. `testcase_network_server_lifecycle()` covers Plain TCP loopback, admission rejection, callback ordering, concurrent connection admission, managed Session retirement, Consumer queue settlement, and platform-specific IOCP completion drain. `testcase_network_multiplexer_lifecycle()` covers pending-break delivery, operation-lease retirement, and UDP listener restart. `testcase_network_server_worker_lifecycle()` covers Producer/Consumer Worker start, stop-signal failures, partial startup, and start-versus-close races. `testcase_network_server_close_retry()` covers listener-close failure, exactly-once disconnect delivery, preserved Session drain ownership, final Multiplexer close retry, and resource teardown. TLS-Accept Worker quiescence and failed accepted-socket close retry are deliberately tested in the TLS-owned Network Server transport group, not in Net.

- **Epoll stale event and FD reuse:** Linux-only `testcase_network_epoll_fd_reuse()` in `gpt/linux/testcase_network_epoll_fd_reuse.cpp` uses two real loopback TCP connections registered with `multiplexer_epoll`. Both accepted sockets are made readable before the event loop starts, so the first `epoll_wait()` batch contains both registrations. During the first callback, the test unbinds and closes the other socket, forces its numeric descriptor onto a new loopback connection, and registers the replacement. It verifies that the old batch entry is discarded, that an unbind carrying the old registration identity cannot remove the replacement, and that the replacement receives its own later data event. A pipe registered before the loop starts acts as a batch barrier: the first callback signals it, and because the pipe was not ready when the original `epoll_wait()` returned, its callback can run only after the remaining original-batch entries have been processed. The test sends the replacement payload only from that barrier callback, so a stale dispatch is distinguishable from the replacement socket's genuine readable event without timing-based sleeps.

- **HPACK Huffman:** each RFC sample is encoded and compared with fixed hexadecimal bytes; the result is decoded and checked for success and equality with the original sample.
- **RFC 7541:** integer and header representations are checked against selected fixed encodings, decoded values, and dynamic-table state. The exact assertions vary by example.
- **OAuth authorization-code lifecycle:** six isolated GPT scenarios cover client/redirect binding, expiry, single-use redemption, replay rejection, mismatch retry preservation, and rejection of legacy unbound codes.
- **OAuth successful token response:** three isolated GPT scenarios check the Authorization Code, Password, and Client Credentials success schemas, including Bearer token type, `expires_in`, cache headers, and grant-specific refresh-token presence.
- **OAuth Client Credentials authentication:** five isolated route-level GPT scenarios verify fail-closed behavior when token-endpoint authentication is unconfigured, rejection when authentication is configured only after `apply()`, missing-credential challenge behavior, resolver acceptance for the matching client, and rejection of a mismatched `client_id`.
- **OAuth refresh-token grant:** fourteen isolated scenarios progress from credential-store rotation, client binding, expiry and revocation through access-token-only grants, authenticated and public-client route dispatch, concurrent replay, token-family revocation, and scope narrowing.
- **OAuth credential-store lifecycle:** four isolated scenarios cover client removal and dependent code/token cleanup, duplicate client registration and owner-index integrity, expired token-pair cleanup while retaining live clients, and authorization-code expiry cleanup.
- **RFC 7009 token revocation:** six isolated route-level scenarios cover refresh-token and access-token family invalidation, unknown/wrong-client token handling, unsupported `token_type_hint` fallback, malformed/duplicate parameters and method rejection, and confidential-client authentication.
- **OAuth request-parameter multiplicity and token-form validation:** twenty isolated route-level scenarios reject repeated standard authorization/token parameters, preserve safe error redirects, reject ambiguous client/redirect targets, avoid echoing ambiguous state, allow repeated extension parameters, and validate form decoding, media type, required fields, UTF-8, and unsupported grants.

The HTTP/1.1 OAuth dispatch follows the study progression in `testcase_gpt.cpp`: authorization-code lifecycle, successful token response, Client Credentials authentication, refresh-token grant, credential-store lifecycle, RFC 7009 revocation, then request-parameter multiplicity. This order is pedagogical, not a shared-state dependency. Each scenario constructs its own credential store or route fixture; cases that need a second client or fallback path create a separate local fixture rather than relying on state left by an earlier scenario.

**Scenario / Action / Expected — refresh-token rotation:** a client receives an access/refresh pair; the test exchanges the refresh token and then attempts replay. Expected: the replacement pair is valid, the original pair is no longer usable, and a rejected replay cannot consume or invalidate a different client's credentials.

**Scenario / Action / Expected — token revocation:** a confidential client submits an authenticated RFC 7009 request with an access or refresh token. Expected: revoking either member invalidates the associated token family; unknown or wrong-client tokens receive the protocol-defined successful response without cross-client revocation.

**Scenario / Action / Expected — duplicate parameters:** an authorization or token request contains a repeated standard parameter, an ambiguous redirect/client target, or a repeated extension parameter. Expected: ambiguous standard inputs fail safely without reflecting untrusted state or redirect targets, while unknown extension parameters remain permitted where the protocol allows them.
- **HTTP authentication scheme matching:** six isolated GPT scenarios verify case-insensitive complete-token dispatch for Basic, Digest, and Bearer; the default Bearer resolver preserves case-sensitive token lookup and rejects a longer `BearerExtra` scheme.
- **RFC 6750 Bearer syntax and challenge policy:** sixteen isolated GPT scenarios validate the complete `b64token` grammar before resolver dispatch, reject repeated Authorization fields, distinguish `invalid_request` from `invalid_token`, and preserve application-owned `insufficient_scope` / mixed-scheme challenges.
- **HTTP client request-target:** the URL-based client loopback regression verifies that a literal URI fragment is omitted, escaped `%23` path octets and GET query parameters are preserved, and the callback sees the decoded path/query without the fragment.
- **HTTP/2 frame compose/read:** constructed frames are serialized and compared with expected hexadecimal vectors; the expected bytes are parsed into a second frame and reserialized for a byte-equality check. Examples include SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY, and ALTSVC.
- **ACL:** address, CIDR, and range rules are evaluated in whitelist and blacklist modes against expected booleans. IPv6 execution depends on `SUPPORT_IPV6`.
- **QPACK:** RFC 9204 examples and capacity/stream tests check selected encoded bytes, decoded fields, dynamic-table state, eviction events, and stream-processing status. These are codec-layer checks, not a live QUIC/HTTP/3 transaction.

## 3. Evidence

### Source-level coverage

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

#### Network Session manager and callback lifetime

```text
manager.connected() -> manager-owned registration reference
  -> manager.find() -> independent lookup reference
  -> ready_to_close() -> transfer manager reference
  -> release manager reference
  -> lookup reference still keeps Session alive
  -> release lookup reference -> Session/socket cleanup

manager.connected() -> event_queue.post() -> queue reference
  -> ready_to_close() + release manager reference
  -> event_queue.pop() transfers queue reference to consumer
  -> callback addref() for asynchronous retention
  -> consumer release() -> callback reference still keeps Session alive
  -> callback completion release() -> Session/socket cleanup
```

**Assertion strength:** two deterministic lifetime checks use a test socket's close/destruction markers to verify the last-reference boundary. They exercise manager registration, lookup, deregistration, queue transfer, and explicit callback retention. They do not cover IOCP operation pins or epoll stale-event/FD-reuse behavior.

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

### Lifecycle verification boundary

The Network testcase target is the unit-test layer for the shared server/session lifecycle. Its lifecycle groups verify internal lifecycle behavior; they do not replace applet-level interoperability checks:

- `testcase_network_server_lifecycle()` exercises listener startup, TCP loopback admission, callback ordering, Session retirement, Consumer settlement, and platform-specific completion drain.
- `testcase_network_multiplexer_lifecycle()` exercises pending-break delivery, operation-lease retirement, and UDP listener restart.
- `testcase_network_server_worker_lifecycle()` exercises Producer/Consumer startup and shutdown, stop-signal failures, partial startup, and start-versus-close races.
- `testcase_network_server_close_retry()` exercises retryable listener/Multiplexer close failures, exactly-once disconnect delivery, preserved retirement ownership, and resource teardown.
- TLS-Accept shutdown and failed accepted-socket close retry are covered by the TLS-owned Network Server transport tests, not by the Network target alone.

A regression report must identify the exact source HEAD and platform, and must include the complete `test-net` result when the Network Server implementation is in scope. A passing `test-tls` run is supplementary evidence; it is not a substitute for `test-net` or for restarting a runnable applet against an independent peer.

At source HEAD `d9b83e030154c2d307c441b29b587d2dbe2df117`, the user supplied full `test-tls` results on Windows / MINGW64 and Linux. No `test-net` result or post-restart applet interoperability result was supplied at this HEAD, so neither is claimed here.

## 4. Relationships

- `test/testcase/net/sample.cpp` — shared entry point and testcase dispatch only.
- `test/testcase/net/gpt/session/testcase_network_session_lifetime.cpp` — manager/queue/callback/retirement assertions, the Protocol Session output-staging FIFO regression, and lifecycle/output-ownership diagrams.
- `test/testcase/net/gpt/windows/testcase_network_iocp_lifetime.cpp` — Windows TCP/UDP IOCP completion and cancellation lifetime regressions.
- `test/testcase/net/gpt/linux/testcase_network_epoll_fd_reuse.cpp` — Linux loopback epoll stale-event/FD-reuse regression, including the batch-barrier diagram and callback sequence.
- `test/testcase/net/gpt/testcase_http1_message_framing.cpp`, `testcase_http1_message_semantics.cpp`, and `testcase_http1_client_server_loopback.cpp` — RFC 9112 message framing, semantic decoding, and client/server connection integration.
- `test/testcase/net/gpt/testcase_gpt_http_header_fields.cpp` — ten HTTP field-occurrence/consumption scenarios, including HTTP/2 HEADERS/CONTINUATION, Cookie combination, PUSH_PROMISE field-block roundtrip, and response Set-Cookie serialization; also two adjacent malformed-HPACK checks.
- `test/testcase/net/hpack/testvector_hpack.cpp` and `testvector_hpack.yml` — HPACK YAML consumer and vectors.
- `test/testcase/net/hpack/testcase_huffman.cpp` — Huffman known-answer and round-trip checks.
- `test/testcase/net/hpack/testcase_rfc7541.cpp` — RFC 7541 integer/header representation examples.
- `test/testcase/net/gpt/hpack/testcase_gpt_hpack_decoder.cpp` — independent malformed-input, dynamic-table capacity, size-update, and decode-status regressions.
- `test/testcase/net/http/testvector_http2.cpp` and `testvector_http2.yml` — HTTP/2 YAML protocol-consumption path.
- `test/testcase/net/http/testcase_http2_frame.cpp` — basic frame compose/read byte comparisons.
- `test/testcase/net/gpt/http2/testcase_gpt_http2_hpack_state.cpp` — connection-level directional HPACK, peer SETTINGS_HEADER_TABLE_SIZE, and CONTINUATION state.
- `test/testcase/net/qpack/` — RFC 9204, capacity, and stream test sources.

## 5. References


The Network Server shutdown/admission translation unit, `gpt/session/testcase_network_server_lifecycle.cpp`, contains the following loopback regressions:

- `test_network_server_concurrent_connection_admission` releases eight client threads from a shared start barrier and holds the first accept-control callback while all client-side loopback TCP connect calls complete. After releasing the callback, it verifies that every connection is admitted exactly once with a distinct Session key, then checks one matching disconnect callback and one accepted-context close per Session.
- `test_network_server_shutdown_rejects_late_session_admission` pauses the accept-control callback and verifies the shutdown admission boundary rejects late Session registration and worker startup.
- The source documents TLS-accept shutdown ownership: queued sockets are closed through the TLS-accept failure path, the active socket is interrupted but not closed by the close caller, and the TLS-accept worker closes it after the adapter call returns. The worker is then stopped and joined before context teardown. This is an implementation ownership sequence, not a separately named testcase.
- `test_network_server_consumer_queue_shutdown_settlement` blocks the first read callback, waits until a second Session work item is queued, and starts server shutdown. It verifies that close waits for the active consumer, the pending item is not dispatched, the queued Session reference is released by shutdown, and the protocol registration remains held until the consumer has joined and is then released exactly once.
- Windows-only `test_network_server_iocp_completion_drain` starts one IOCP producer for three accepted loopback Sessions, blocks the first delayed adapter-context close, and verifies that shutdown waits for the remaining cancellation completions before signaling and joining the producer. It asserts all three adapter contexts close exactly once and each Session receives exactly one shutdown disconnect callback.


### HTTP/1.x legacy header continuation unfolding

The GPT dispatcher includes 34 independent cases: twelve semantic request cases, twelve semantic response cases, and ten framing-boundary cases. The suite verifies SP/HT continuation normalization, repeated-field occurrence ownership, malformed/orphan rejection, folded Content-Length and Transfer-Encoding framing, chunked body decoding, and HTTP/1.0 compatibility. See the GPT testcase guide.


### HTTP/2 inbound request assembly

The GPT group `testcase_http2_request_message()` exercises request-level semantics after individual frames have been decoded. It covers Host / :authority comparison and normalization (case-insensitive host names, scheme-based default-port normalization, percent-encoded unreserved characters, and equivalent IPv6 literals and IPvFuture forms), authority syntax rejection (http/https userinfo, malformed ports and IPv6), non-http scheme userinfo handling, Host userinfo and duplicate Host rejection, CONNECT explicit-port and Host matching/mismatch, asterisk-form OPTIONS authority rules, Host fallback when :authority is absent for ordinary http/https requests, HTTP/2 field-value rejection of CTL/DEL and edge whitespace plus acceptance of interior SP/HTAB and obs-text, URI scheme syntax, Content-Length: 0, matching DATA lengths across multiple frames, identical and conflicting repeated Content-Length values, absent and malformed Content-Length, padded DATA accounting, separate trailing HEADERS, rejection of trailer pseudo-fields and trailing HEADERS without END_STREAM, isolation of trailer Host/Content-Length from initial request fields, short and overlong bodies, and stream-local reset behavior. A mismatch or malformed request produces a stream-scoped RST_STREAM / PROTOCOL_ERROR before application publication. A follow-on stream verifies that a request failure does not invalidate unrelated stream assembly. TLS certificate/SNI identity and deployment-origin authorization are separate concerns; HTTP/2 response status/method framing is tracked separately.
