## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1107                    │
│ Source base : Revision 1153                  │
│ Documented with GPT-6                        │
│ — testcase inputs, procedures & verification │
└──────────────────────────────────────────────┘
```

# Network Testcases

## 1. What

`test/testcase/net/` is the network testcase group. Its entry point, `sample.cpp`, registers separate tests for IP address ACLs, network Session reference lifetime, HPACK/Huffman and RFC 7541 behavior, RFC 9112 HTTP/1.1 message framing, HTTP/2 parsing and frame handling, and QPACK/RFC 9204 behavior. The directory is not one end-to-end network interoperability test: each child test exercises a narrower API or vector path.

The YAML-backed paths use two distinct models:

- **HPACK:** a compressed header block is input; the decoded header name/value multimap is compared with the vector's expected `keyvalue` map. A shared dynamic table carries state across items.
- **HTTP/2:** a serialized frame byte sequence is input to a stream/protocol/session consumption path; the testcase checks the returned processing status. This path does not compare a generated response frame or decoded request fields against a YAML expected-value map.

The group also includes tests that do not use these YAML schemas, such as the explicit RFC 7541 known-answer examples, HTTP/2 frame compose/read checks, ACL decisions, and QPACK examples.

## 2. How

### 2.1 Test dispatch and build inputs

1. The network testcase entry point in `sample.cpp` creates the shared command-line and testcase harness. Shared Session ownership/retirement tests live under `gpt/session/`; Linux-specific regressions live under `gpt/linux/`; Windows-specific regressions live under `gpt/windows/`. CMake selects the platform directory, so those platform-only translation units do not need their own `__linux__` or `_WIN32` guards. Platform conditionals remain in the dispatcher in `sample.cpp`.
2. It dispatches the network testcase functions: `testcase_acl()`, `testcase_network_session_lifetime()` and `testcase_network_server_shutdown()` from `gpt/session/` (simultaneous TCP connection admission, admission-boundary, managed-Session retirement, consumer/queue settlement, IOCP completion-drain, and queued/in-flight TLS-accept shutdown regressions), and (on Linux) `testcase_network_epoll_fd_reuse()` from `gpt/linux/`; `testcase_huffman()` and `testcase_rfc7541()`; `testcase_testvector_hpack()`; `testcase_http()` and `testcase_http1_message_framing()` for HTTP/1.1; `testcase_http2_frame()` and `testcase_testvector_http2()` for HTTP/2; and `testcase_capacity()`, `testcase_qpack_stream()`, and `testcase_rfc9204()`.
3. The network testcase CMake configuration collects common sources and selects `gpt/linux/*.cpp` on Unix or `gpt/windows/*.cpp` on Windows, copies YAML data into the test build directory, and registers the `net` test target.
4. YAML-driven tests depend on the relevant vector files being available in the build's testcase data location. Their actual data interpretation and assertions are described in the owning subdirectory README.

### 2.2 YAML vector formats

The group has two YAML vector formats. Their full schema examples and test-specific consumption procedures are maintained in the README for the code that consumes them, avoiding duplicate schema definitions here.

- **HPACK:** `testvector_hpack.cpp` consumes `item`, Base16-encoded `hpack`, and expected `keyvalue` fields. See [HPACK testcases](hpack/README.md) for the authoritative schema and numbered decode procedure. The expected decoded multimap is compared with the actual decoded header map. The dynamic table is shared across the item loop, so vector order and state transitions matter.
- **HTTP/2:** `testvector_http2.cpp` consumes `item` and Base16-encoded `frame` bytes. See [HTTP testcases](http/README.md) for the authoritative schema and numbered protocol-consumption procedure. The callback records the HTTP/2 session consume status; it does not compare expected request fields or response bytes from the YAML.

### 2.3 Other testcase procedures

The remaining tests use inputs constructed directly in C++ rather than these two YAML schemas.

- **Network Session lifetime:** `testcase_network_session_lifetime()` in `gpt/session/testcase_network_session_lifetime.cpp` uses the real `network_session_manager`, `network_session`, and shared-reference queue with a lightweight `server_socket` test double. It verifies manager lookup and callback-retention references on both platforms. A separate Windows-only `testcase_network_session_iocp_lifetime()` dispatches `gpt/windows/testcase_network_iocp_lifetime.cpp`, which uses loopback TCP and UDP sockets to verify that `WSARecv` and `WSARecvFrom` pending operations pin the Session until successful completion or socket-close cancellation completion is consumed. The manager test also checks that an already-acquired lookup reference cannot initiate producer or send work after retirement, that lookups and retirement serialize correctly when started concurrently, and that duplicate retirement cannot transfer the manager reference twice. The retirement diagram in `gpt/session/testcase_network_session_lifetime.cpp` distinguishes the Session object's reference lifetime from the accepted transport-context lifetime; an outstanding IOCP receive delays adapter-context destruction only until its completion is consumed.

- **Network server shutdown and managed Session retirement:** `testcase_network_server_shutdown()` in `gpt/session/testcase_network_session_lifetime.cpp` covers the following contracts. The Protocol Session object-model case verifies that a stateful Protocol factory creates one optional Protocol Session, factory failure leaves the Network Session unbound and permits a later bind, repeated binding to the same Protocol is idempotent, conflicting Protocol binding is rejected, registry removal does not destroy a Protocol retained by a Network Session, child session-data ownership transfers only on successful insertion, duplicate insertion is rejected, and remove/clear plus final teardown destroy each child exactly once in the required order. A separate stream-path regression confirms that the first recognized Protocol is bound to the Network Session, later messages use that retained Protocol after registry removal, and stateless binding does not allocate a Protocol Session. The parser-progress regression verifies that the optional Protocol Session reaches the session-aware parser overload, incomplete input remains buffered across calls, exact consumed prefixes are delivered, trailing bytes remain for the next message, and the retained Protocol continues to work after registry removal. It also verifies that the default Protocol factory represents a stateless Protocol by returning success with a null Protocol Session. The admission-boundary case pauses a real loopback TCP accept callback before Session registration; shutdown must reject the late Session, close its adapter context once, and emit no `mux_connect`. The managed-stream case establishes a real loopback connection, then closes the server while the Session remains registered; shutdown must emit exactly one `mux_disconnect` callback for that Session. The manager-level retirement case transfers stream and shared UDP Session references out of their maps, rejects new work after retirement, closes each adapter context exactly once, and confirms that retiring the shared UDP wrapper does not close the borrowed native listener descriptor. The TLS-accept case separately verifies queued/in-flight handshake cleanup and worker join. The consumer/queue settlement case holds one callback in flight, leaves a second received payload pending, and verifies the finish-in-flight/discard-pending policy, exact queue-reference release, and protocol-registration lifetime. The output-disposition regression transfers Protocol Session close-after-flush and abort markers into the Network Session output FIFO: graceful close waits for staged plaintext and adapter output to drain, while abort discards unsent plaintext and pending TLS ciphertext and requests immediate retirement. The TLS adapter test verifies that close is not settled until retained ciphertext reports drained. A Windows-only IOCP loopback extension verifies that close-after-flush delivers the ordered `RS` bytes before peer EOF, whereas abort retires without submitting the staged bytes. The existing IOCP Send lease/completion path remains responsible for preserving any already-submitted buffer until its completion is consumed. These tests cover output disposition and the existing Send completion path, not the separate close/cancellation/shutdown race matrix still assigned to TG-02-04-05. The event-loop startup regression requests a concurrent break before the worker registers its controller token, then verifies that the pending stop is consumed by that worker and does not leak into a later loop. It also keeps an already-broken registration beside another active loop and verifies that a repeated one-loop stop does not interrupt the active loop. The final-resource-teardown case starts and then explicitly joins the producer/event and consumer worker groups before close; it checks one listener close and the release ordering of server-owned versus caller-owned protocol and server-socket references. A Windows-only IOCP completion-drain case opens three real loopback connections with one producer worker, blocks the first adapter-context close after its cancellation completion is dispatched, and verifies that shutdown does not stop the dispatcher until all three completion references and adapter contexts have been released. The shared network testcase translation unit still runs on both MinGW64 / IOCP and Ubuntu20 / epoll; the IOCP-only drain assertion is N/A on Linux, while the shared shutdown regressions run on both platforms. Runtime evidence must be recorded at the exact tested source HEAD.

- **Epoll stale event and FD reuse:** Linux-only `testcase_network_epoll_fd_reuse()` in `gpt/linux/testcase_network_epoll_fd_reuse.cpp` uses two real loopback TCP connections registered with `multiplexer_epoll`. Both accepted sockets are made readable before the event loop starts, so the first `epoll_wait()` batch contains both registrations. During the first callback, the test unbinds and closes the other socket, forces its numeric descriptor onto a new loopback connection, and registers the replacement. It verifies that the old batch entry is discarded, that an unbind carrying the old registration identity cannot remove the replacement, and that the replacement receives its own later data event. A pipe registered before the loop starts acts as a batch barrier: the first callback signals it, and because the pipe was not ready when the original `epoll_wait()` returned, its callback can run only after the remaining original-batch entries have been processed. The test sends the replacement payload only from that barrier callback, so a stale dispatch is distinguishable from the replacement socket's genuine readable event without timing-based sleeps.

- **HPACK Huffman:** each RFC sample is encoded and compared with fixed hexadecimal bytes; the result is decoded and checked for success and equality with the original sample.
- **RFC 7541:** integer and header representations are checked against selected fixed encodings, decoded values, and dynamic-table state. The exact assertions vary by example.
- **HTTP/2 frame compose/read:** constructed frames are serialized and compared with expected hexadecimal vectors; the expected bytes are parsed into a second frame and reserialized for a byte-equality check. Examples include SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY, and ALTSVC.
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

### 3.2 Documentation and verification status

The latest available aggregate report is indexed in [Test Report Snapshot](../test-report-status.md): **Revision 1104 · MinGW64/GCC · CTest (conversation-supplied run context)**, with 268 pass, 1 expt, 0 fail, 0 skip and 0 triv entries for the entire `net` group. The report does not independently identify the tested source commit or exact build configuration, and it does not provide separate HPACK, HTTP, ACL or QPACK totals. Do not attribute the parent-group count to an individual path.

This documentation update did not execute tests. The source-level diagrams describe inspected assertions, not a new runtime result.

## 4. Relationships

- `test/testcase/net/sample.cpp` — shared entry point and testcase dispatch only.
- `test/testcase/net/gpt/session/testcase_network_session_lifetime.cpp` — manager/queue/callback/retirement assertions, the Protocol Session output-staging FIFO regression, and lifecycle/output-ownership diagrams.
- `test/testcase/net/gpt/windows/testcase_network_iocp_lifetime.cpp` — Windows TCP/UDP IOCP completion and cancellation lifetime regressions.
- `test/testcase/net/gpt/linux/testcase_network_epoll_fd_reuse.cpp` — Linux loopback epoll stale-event/FD-reuse regression, including the batch-barrier diagram and callback sequence.
- `test/testcase/net/gpt/testcase_http_gpt.cpp` — RFC 9112 HTTP/1.1 message-framing regression cases, named by RFC section or behavior rather than internal tracking IDs.
- `test/testcase/net/hpack/testvector_hpack.cpp` and `testvector_hpack.yml` — HPACK YAML consumer and vectors.
- `test/testcase/net/hpack/testcase_huffman.cpp` — Huffman known-answer and round-trip checks.
- `test/testcase/net/hpack/testcase_rfc7541.cpp` — RFC 7541 integer/header and dynamic-table assertions.
- `test/testcase/net/http/testvector_http2.cpp` and `testvector_http2.yml` — HTTP/2 YAML protocol-consumption path.
- `test/testcase/net/http/testcase_http2_frame.cpp` — frame compose/read byte comparisons.
- `test/testcase/net/qpack/` — RFC 9204, capacity, and stream test sources.
- [Test Report Snapshot](../test-report-status.md) — aggregate runtime report and provenance limits.

## 5. References


The Network Server shutdown/admission translation unit, `gpt/session/testcase_network_server_shutdown.cpp`, contains the following loopback regressions:

- `test_network_server_concurrent_connection_admission` releases eight client threads from a shared start barrier and holds the first accept-control callback while all client-side loopback TCP connect calls complete. After releasing the callback, it verifies that every connection is admitted exactly once with a distinct Session key, then checks one matching disconnect callback and one accepted-context close per Session.
- `test_network_server_shutdown_rejects_late_session_admission` pauses the accept-control callback and verifies the shutdown admission boundary rejects late Session registration and worker startup.
- `test_network_server_tls_accept_shutdown_quiescence` holds one accepted socket inside a blocking TLS-accept test adapter, queues a second accepted socket, then closes the server. It verifies that shutdown interrupts the active adapter call, closes the queued peer, invokes adapter failure cleanup once for each of the active and queued sockets, calls the worker stop hook once, and returns only after the TLS worker has exited. A bounded fallback unblocks the test adapter if cancellation regresses, so the testcase reports failure rather than hanging indefinitely.
- `test_network_server_consumer_queue_shutdown_settlement` blocks the first read callback, waits until a second Session work item is queued, and starts server shutdown. It verifies that close waits for the active consumer, the pending item is not dispatched, the queued Session reference is released by shutdown, and the protocol registration remains held until the consumer has joined and is then released exactly once.
- Windows-only `test_network_server_iocp_completion_drain` starts one IOCP producer for three accepted loopback Sessions, blocks the first delayed adapter-context close, and verifies that shutdown waits for the remaining cancellation completions before signaling and joining the producer. It asserts all three adapter contexts close exactly once and each Session receives exactly one shutdown disconnect callback.
