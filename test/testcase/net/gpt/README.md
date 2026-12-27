## Publication

```text
hotplace source tree
Edition 2 · Revision 1158
Source base : Revision 1158
Documented with GPT-6
— Network Session, Protocol, server lifecycle, and HTTP/1.x / HTTP/2 test scenarios
```

# Network GPT Testcases

## 1. Purpose and scope

The `gpt/` testcase tree contains focused regression scenarios for the shared Network Server / Session architecture, platform event lifetimes, and HTTP/1.1 integration. It is arranged as a study path: start with Session and Datagram Peer lifetime, follow the shared stateless Protocol input path and exact-prefix dispatch, examine Send queue ownership, then study direct Multiplexer behavior, Network Server admission and Session retirement, Worker start/stop, retryable close, and platform-specific completion/readiness. HTTP/2 study proceeds from independent HPACK decoder/table tests to basic frame serialization, then connection-scoped directional HPACK state and finally request assembly with Content-Length and trailer semantics. HTTP/1.1 progresses from message framing through legacy header continuation unfolding and semantic body decoding to client/server connection integration.

The HTTP test sources are grouped by protocol scope: `http/` contains field-occurrence behavior shared across HTTP/1.1 and HTTP/2; `http1/` contains HTTP/1.x framing, semantics, authentication, and Plain TCP client/server integration; `http2/` contains HTTP/2 request assembly. The existing `session/`, `linux/`, and `windows/` directories retain their Network lifecycle and platform-specific roles.

The Net tree owns transport-neutral Network behavior and Plain TCP fixtures. TLS Adapter send/input assertions, TLS handshake fixtures, and TLS-Accept Worker cleanup/close-retry scenarios belong to the TLS GPT tree. The server selects a Plain, OpenSSL, or Trial adapter behind the shared socket contract; adapter-specific assertions are registered by the TLS testcase target.

## 2. Dispatch and study order

The Network target's `sample.cpp` initializes the harness and invokes `testcase_gpt()`; `testcase_gpt.cpp` owns the GPT group dispatch in this order:

1. `testcase_network_session_lifetime()`
2. `testcase_network_session_protocol()`
3. `testcase_network_session_send()`
4. `testcase_network_server_lifecycle()`
5. `testcase_network_multiplexer_lifecycle()`
6. `testcase_network_server_worker_lifecycle()`
7. `testcase_network_server_close_retry()`
8. Windows only: `testcase_network_session_iocp_lifetime()`
9. Linux only: `testcase_network_epoll_fd_reuse()`

This is a learning progression, not a dependency between test functions. The HTTP/1.1 groups run in dispatcher order: `testcase_http1_message_framing()`, `testcase_gpt_http_header_folding()`, `testcase_http1_message_semantics()`, `testcase_gpt_http_header_fields()`, `testcase_gpt_http_authentication()`, `testcase_gpt_http_bearer_syntax()`, `testcase_http1_client_server_loopback()`, the Digest request-target binding regression `testcase_http_digest_uri_binding()`, the Digest directive validation group `testcase_gpt_http_digest_directives()`, the Digest nonce-count replay group `testcase_gpt_http_digest_replay()`, the OAuth authorization-code lifecycle group `testcase_gpt_http_oauth_authorization_code()`, the successful token-response schema group `testcase_gpt_http_oauth_token_response()`, the Client Credentials authentication group `testcase_gpt_http_oauth_client_authentication()`, the refresh-token lifecycle group `testcase_gpt_http_oauth_refresh_token()`, and the OAuth request-parameter multiplicity group `testcase_gpt_http_oauth_parameter_multiplicity()`. The HTTP/2 sequence follows the dispatcher: `testcase_gpt_hpack()` (independent HPACK decoder and table contracts), `testcase_http2_frame()` (basic frame compose/read), `testcase_gpt_http2_hpack_state()` (connection-level HPACK direction, peer SETTINGS, and CONTINUATION placement), then `testcase_http2_request_message()` (request assembly).

| Order | Source | Scenarios | Study focus |
|---|---|---:|---|
| 1 | `session/testcase_network_session_lifetime.cpp` | 16 functions | Session manager lookup/callback leases, retirement, DTLS peer unregister and handshake rollback, concurrent peers, UDP peer isolation/capacity, expiry, replacement, parser-failure isolation, and server-conf option propagation. |
| 2 | `session/testcase_network_session_protocol.cpp` | 10 functions | Network Stream Read Queue contract, standalone `network_protocol_session` child-data ownership, shared stateless Protocol classification, accumulated-buffer parser progress, registry reference lifetime, exact-prefix/suffix delivery, and retry after downstream failure. |
| 3 | `session/testcase_network_session_send.cpp` | 9 functions (7 shared, 1 Linux-only, 1 Windows-only) | Plain TCP partial writes, native Wire FIFO progression, asynchronous buffer leases, generic Adapter preparation, and Send disposition. TLS Adapter assertions are in the TLS target. |
| 4 | `session/testcase_network_server_lifecycle.cpp` | 14 functions + Plain TCP loopback | Plain callback and registered-Protocol loopback, late-admission rejection, callback-gated Session retirement, in-flight accept-control handler replacement, eight-client concurrent admission using mutexes and threads, Consumer queue/callback settlement, Multiplexer quiescence, and IOCP completion drain. |
| 5 | `session/testcase_network_multiplexer_lifecycle.cpp` | 5 functions | Pending-break delivery with concurrent test execution, operation-lease retirement, late IOCP Producer entry during shutdown drain, epoll callback/registration lock ordering and descriptor reuse, and UDP start/Receive-rearm synchronization using mutexes and threads. |
| 6 | `session/testcase_network_server_worker_lifecycle.cpp` | 14 functions | Producer/Consumer signal-failure retry, partial Worker startup, and start-versus-close races coordinated with mutexes and threads. |
| 7 | `session/testcase_network_server_close_retry.cpp` | 5 functions | Listener-close failure, no duplicate disconnect delivery, preserved Session drain ownership during concurrent close, final Multiplexer close retry, and final resource teardown. |
| 8 | `windows/testcase_network_iocp_lifetime.cpp` | 9 functions | Pending Receive/Send ownership, re-arm exclusion, FIFO ordering, completion barriers, submission failure, cancellation, and abort while Send is pending. |
| 9 | `linux/testcase_network_epoll_fd_reuse.cpp` | 3 functions | Stale event rejection after descriptor reuse, writable-interest transitions, and event-batch ordering. |

### HPACK codec and HTTP/2 connection state

The HPACK learning path separates codec-local behavior from HTTP/2 connection behavior:

1. `gpt/hpack/testcase_gpt_hpack_decoder.cpp` tests malformed Huffman/integer/string input, exact dynamic-table capacity, size-update placement, and fluent decode status. Every scenario owns a fresh decoder and dynamic table.
2. `http/testcase_http2_frame.cpp` retains the basic SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY, and ALTSVC frame compose/read examples.
3. `gpt/http2/testcase_gpt_http2_hpack_state.cpp` tests the connection's inbound decoder and outbound encoder contexts, peer SETTINGS direction, and size updates split across HEADERS/CONTINUATION.
4. `http2/testcase_http2_request_message.cpp` then tests request-level Content-Length and trailer semantics after frame decoding.

```text
HPACK representation
        |
        v
  decoder + table
        |
        +---- malformed input / cursor / output
        |
        +---- capacity boundary / eviction
        |
        +---- leading size updates
                    |
                    v
             HTTP/2 header block
                    |
          +---------+---------+
          |                   |
          v                   v
  inbound decoder      outbound encoder
  request direction    response direction
          ^                   ^
          |                   |
     peer SETTINGS_HEADER_TABLE_SIZE
                    |
                    +---- limits outbound only

HEADERS -- CONTINUATION -- first field -- END_HEADERS
   |            |
   +-- size update allowed before first field
                |
                +-- size update rejected after first field
```

The tests intentionally distinguish two state scopes: a decoder test's table is local to that test, while multiple streams in one HTTP/2 scenario share the same connection-level table. Separate HTTP/2 scenarios construct new Session/Protocol fixtures so their results do not depend on the preceding scenario.

### Multiplexer event-loop boundary

The pending-break scenario runs a second test caller concurrently so a Controller registration can overlap a pending break. Mutexes coordinate the shared test state; the Multiplexer remains an event-loop abstraction.

```text
Test caller          Helper thread          Multiplexer
    |                     |                      |
    |-- create active registration ------------>|
    |-- queue pending break -------------------->|
    |-- start helper ------>|                    |
    |                     |-- create registration ->
    |<-------------------- ready semaphore ------|
    |-- break active registration -------------->|
    |-- repeat pending break -------------------->|
    |-- release helper ---->|                    |
    |                     |-- close registration ->
```

**Expected:** the pending break is delivered to the late registration without stopping the unrelated active loop; after the helper closes its registration, a later registration starts unbroken. The Multiplexer remains an event-loop abstraction throughout.

### IOCP Producer entry during shutdown drain

The IOCP regression acquires an operation lease, closes native-operation admission with `request_shutdown()`, and posts a completion **before starting any Producer**. At this point the test has one outstanding operation lease and one queued IOCP completion with no consumer thread. It then starts the Event Loop worker and requires that late-starting Producer to dispatch the queued completion.

**Expected:** the test reproduces the important debugger state (pending work + queued completion + no Producer), then proves that shutdown does not reject a late-starting drain Producer. It also asserts that new operation-lease acquisition stays closed and that Event Loop entry is rejected again after the final lease is released. This does not reopen operation submission.

### epoll callback and registration lifetime

The Linux regression holds a readiness callback open while another caller changes write interest and attempts to unbind the same descriptor. After the callback returns and unbind completes, the test binds the descriptor again.

**Scenario:** an epoll event admits a callback for one registration. While the callback is paused, another caller updates write interest and starts an external unbind.

**Action:** the write-interest update must complete while the callback remains paused. External unbind must wait for the active callback to finish; only after unbind returns does the test publish a replacement registration for the descriptor.

**Expected:** callbacks execute without holding `registration_lock`, so a callback can enter Session Send paths that update EPOLLOUT without reversing the lock order. A separate recursive dispatch lock preserves callback serialization and makes external unbind wait for in-flight callbacks, while still permitting a callback to unbind its own registration. The retired registration pin prevents a same-descriptor replacement from being published before a self-unbinding callback returns.

```text
epoll loop      Callback       Write caller      Unbind       Replacement
    |               |               |              |               |
    |-- dispatch pin>|               |              |               |
    |-- invoke ----->|               |              |               |
    |               | pause         |              |               |
    |               |<-- set_write_interest ------|               |
    |               |               |-- success -->|               |
    |               |               |              |-- unbind ---->|
    |               |               |              | waits         |
    |               |-- return ---->|              |               |
    |-- release pin-|               |              |               |
    |               |               |              |-- retired     |
    |               |               |              |<-- bind same descriptor
    |               |               |              |-- publish replacement
```

The same fixture also exercises callback-initiated unbind. Because the callback already owns the recursive dispatch lock, its own unbind marks the registration retired and returns without waiting on itself. A concurrent replacement bind waits on the dispatch pin until the callback returns and the event loop releases that registration.

```text
epoll loop          Callback             Replacement bind
    |                   |                        |
    |-- acquire pin     |                        |
    |-- invoke -------->|                        |
    |                   |-- unbind own entry     |
    |<-- mark retired --|                        |
    |                   | pause before return    |
    |                   |                        |-- bind same descriptor
    |                   |                        | waits for pin
    |<-- callback return|                        |
    |-- release pin     |                        |
    |------------------------------------------->| publish replacement
```

The Network Server lifecycle sequence is intentionally layered. The table above follows the `testcase_gpt.cpp` group-dispatch order; the diagram below follows the conceptual ownership/lifetime progression:

```text
Multiplexer pending break / operation leases
              |
              v
Network Server Accept and admission
              |
              v
Session registration + Consumer callbacks
              |
              v
Session retirement after callback / Multiplexer quiescence
              |
              v
Producer / Consumer stop and join
              |
              v
retryable close + final resource teardown
              |
              v
IOCP completion or epoll readiness boundary
```

The lifecycle group runs Plain TCP loopback before admission and shutdown cases. The eight-client admission regression holds the first accept-control callback until all client-side `connect()` calls complete, then verifies distinct Session keys plus one matching disconnect and accepted-context close per client. This tests concurrent client requests and serialized admission; it does not claim overlapping server-side accept callbacks.

### Concurrent connection admission

The admission regression creates eight client-caller states and runs them on separate threads. A mutex protects the shared ready count and coordinates a barrier before the clients call `connect()`, making the connection requests overlap.

```text
Test main        Client 1        Client 8        Server
   |                |               |              |
   |-- start ------>|               |              |
   |-- start ---------------------->|              |
   |<-- ready ------|               |              |
   |<------------------------------- ready         |
   |-- release barrier ------------>|              |
   |                |-- connect ------------------>|
   |                |               |-- connect -->|
   |<--------------- accept-control sees all -----|
   |-- release accept-control callback ---------->|
```

**Expected:** the server publishes distinct Session keys for the concurrent requests and later delivers one disconnect / accepted-context close for each client. Mutexes and threads coordinate the concurrent client callers; server-side accept-control callbacks remain serialized.
### Callback lifetime and handler replacement

The callback regressions use separate threads to exercise two different boundaries. The Session-retirement case blocks `mux_connect`, starts `retire_session()` on another thread, and verifies that retirement cannot complete until the callback gate is released. The handler-replacement case keeps the first accept-control callback blocked while another thread installs a replacement; after releasing the first callback, a second connection must reach the replacement handler.

```text
Network callback      Test caller       Helper thread       Server
       |                   |                  |                |
       |-- enter / block   |                  |                |
       |                   |-- start work --->|                |
       |                   |                  |-- retire / replace
       |                   |-- assert in-flight boundary       |
       |<-- release gate --|                  |                |
       |-- callback returns ----------------->|                |
       |                   |                  |<-- completion -|
```

**Expected:** Session retirement waits for callback completion; handler replacement can be installed while the old callback is in flight, and subsequent accepts use the new handler. Mutexes protect fixture state while threads exercise the concurrent operations.
### Worker start/close boundary

The Producer and Consumer race scenarios deliberately pause `thread::start()` before the OS Worker is created. A separate thread calls `network_server::close()` while startup admission is still held. The test hook waits for the close request, allows the close path to reach its listener boundary, and verifies that listener retirement has not passed the in-flight startup. Once the hook returns, the Worker is created and shutdown must join it before releasing the listener and Server Socket.

```text
Test caller       start hook        Closer thread       Server
    |                 |                  |                |
    |-- start() ----->|                  |                |
    |                 |-- start_entered ->|                |
    |                 |                  |-- close() ---->|
    |                 |<-- close_started-|                |
    |                 | verify listener close is blocked  |
    |<-- hook returns-|                  |                |
    |-- complete Worker startup ------------------------->|
    |                 |                  |<-- join / close-|
```

**Expected:** close cannot retire the listener while startup admission is paused; after startup completes, close joins the new Worker and releases listener / Server Socket ownership exactly once. Mutexes protect the shared lifecycle state while threads coordinate startup and close.

TLS-Accept shutdown quiescence and failed TLS socket close retry are deliberately not part of the Net lifecycle group. They are registered in the TLS Network Server transport group, where the TLS handshake/Accept fixtures and TLS Adapter assertions are owned.

## HTTP/1.x legacy header continuation unfolding

The legacy RFC 1945 / RFC 2068 / RFC 2616 profile treats a physical header line beginning with SP or HT as a continuation of the immediately preceding field occurrence. RFC 2616 §2.2 defines LWS as CRLF followed by one or more SP/HT octets; parsing unfolds that sequence to one SP. This is a compatibility profile for the older HTTP/1.x specifications, not a claim that obsolete folding is generated or recommended by current HTTP.

The framing parser and the semantic request/response parsers apply the same normalization before using field values. Each parser retains the current field occurrence until an ordinary field line or the empty header/body separator arrives. Repeated field names remain separate ordered occurrences; only the immediately preceding occurrence is extended. Orphan continuations and malformed ordinary field lines are rejected.

**Scenario matrix — 34 isolated cases:**

| Group | Coverage |
|---|---|
| Request semantics (12) | Ordinary value; SP continuation; HT continuation; multiple mixed continuations; continuation of the most recent repeated occurrence; orphan SP; orphan HT; malformed field line; body boundary preservation; folded Transfer-Encoding plus decoded non-empty DATA body; trailing OWS normalization; HTTP/1.0 request compatibility. |
| Response semantics (12) | The same twelve boundaries through the response parser, including chunked body decoding and HTTP/1.0 response compatibility. |
| Framing (10) | Folded ordinary request/response fields; invalid unfolded Content-Length in request/response; valid folded Content-Length in request/response; folded Transfer-Encoding chunked framing in request/response; orphan continuation in request/response. |

```text
HTTP/1.x physical header lines
          |
          v
line begins SP / HT?
   +-- yes: require pending field occurrence
   |         trim trailing OWS and continuation-leading RWS
   |         join with one SP when prior value is non-empty
   |
   +-- no: flush previous field and start next occurrence
          |
          v
   unfolded field occurrence
      +-- Content-Length / Transfer-Encoding -> message boundary
      +-- semantic header collection -> Request / Response fields
```

This implementation replaces obs-fold with one SP for parsed request and response messages. It does not implement the role-specific RFC 9112 §5.2 alternatives that reject a folded request with 400 or discard a folded response with 502, and it does not generate folded fields. HTTP/2 and HTTP/3 field sections are separate binary/compressed representations and are not part of this HTTP/1.x test group.

## 3. Network data path

Read and Send traverse the same conceptual stages in opposite directions. The adapter is selected for the transport; it is not the whole Network Server or Net implementation.

```text
Read direction
=============

native Receive
    |
    v
network_server
    |
    v
network_wire_stream.read_queue
    |
    v
Plain / OpenSSL / Trial Adapter
    |
    v
network_stream.read_queue
    |
    v
network_protocol
    |
    v
protocol_stream
    |
    v
completed protocol message / callback


Send direction
==============

protocol_stream.send_queue
    |
    v
network_protocol
    |
    v
network_stream.send_queue
    |
    v
Plain / OpenSSL / Trial Adapter
    |
    v
network_wire_stream.send_queue
    |
    v
network_server
    |
    v
native Send / IOCP completion
```

The tests examine different boundaries rather than asserting that every transport uses an identical internal operation:

- Session lifetime tests focus on reference ownership, admission, and retirement.
- Protocol tests focus on shared Protocol definitions, current-buffer classification, parser progress, registry reference lifetime, and exact-prefix dispatch. They do not bind Protocol definitions or parser cursors to Network Sessions.
- Send tests follow queue handoff, FIFO order, partial progress, adapter preparation, and asynchronous buffer lifetime.
- Platform tests exercise OS-specific completion or readiness behavior.

## 4. Session and Protocol ownership

A registered `network_protocol` is a shared, stateless definition used to classify and interpret the bytes currently accumulated by a `network_stream`. It is not owned or bound by a Network Session or Datagram Peer. Parser progress comes from the current accumulated input buffer; no per-connection Protocol cursor or parser-state object is retained.

```text
network_protocol_group (shared registry)
             |
             | classify current accumulated bytes
             v
shared network_protocol definition
             |
             | parse current accumulated buffer
             v
call-local parse result
(state / consumed prefix / priority / disposition)
             |
             v
protocol_stream receives the complete prefix
             |
             +--> unconsumed suffix remains in network_stream
```

The classifier's returned Protocol reference is held only for the current classification/parse operation and released by its caller. Removing a registry entry affects later lookups; it does not turn the Protocol into Session-owned state. The standalone `network_protocol_session` object-model test checks child-data insertion, removal, clear, and exactly-once destruction only; it does not represent a per-connection parser cursor or a Network Session binding. Parser-progress scenarios retain incomplete bytes in the Network Stream and deliver only the consumed prefix while preserving the suffix.

## 5. Send ownership and partial progress

The Send tests follow application bytes from Protocol Send staging to the transport queue. A successful partial write is progress, not completion: the remaining FIFO items must stay ordered and owned until later submission or retirement.

```text
Protocol Send
   |
   v
protocol_stream.send_queue
   | transfer
   v
network_stream.send_queue
   | adapter preparation
   v
network_wire_stream.send_queue
   | native Send / async submission
   v
completion or partial progress
   |
   +--> settle the submitted buffer lease
   +--> retain the unconsumed FIFO tail
   +--> schedule the next item only when allowed
```

The Send group includes plain TCP short-write continuation, Wire Send flush, control Send, queue-disposition settlement, FIFO partial flush, asynchronous buffer leases, adapter preparation, TLS input-error propagation, and close-after-flush. Windows IOCP-specific Send storage and lock-boundary cases are conditionally dispatched on Windows; Linux adapter-preparation checks are conditionally dispatched on Linux.

## 6. Shutdown lifecycle

Shutdown must stop new work without destroying the dispatcher needed to consume already-submitted asynchronous completions.

```text
shutdown requested
       |
       v
reject new Session admission
       |
       v
close listener / stop accept work
       |
       v
retire active Sessions
       |
       v
keep IOCP producer dispatchers alive
       |
       v
drain pending Receive / Send completions
       |
       v
join producer workers
       |
       v
settle consumer queue and join consumers
       |
       v
release Protocol, socket, and multiplexer state
```

The IOCP completion-drain scenario holds an adapter-context close while other cancellation completions remain outstanding. The shutdown path must keep its completion dispatcher alive until the pending operations have been consumed and their Session/context references settled. TLS-Accept quiescence and retry are covered by the TLS transport tests, not this Net lifecycle suite.

The concurrent TCP admission regression starts eight client threads behind one barrier. It holds the first accept-control callback until all client-side `connect()` calls complete, then releases admission and verifies distinct Session keys plus one matching disconnect and accepted-context close per client.

```text
8 clients -> shared start barrier -> simultaneous TCP connect calls
                                      |
                                      v
                            first accept-control callback
                                      |
                               held / paused
                                      |
                      all client connect calls complete
                                      |
                              release callback
                                      |
                     distinct Session keys / one connect each
                                      |
                       close clients / matching retirement
```

This is a concurrent client-request/admission test; it does not claim overlapping server-side accept callbacks. The current IOCP path has one accept worker, the epoll producer count defaults to one, and Session registration/connect notification is serialized by the admission lock.

The Linux epoll test uses a pipe barrier to establish event-batch order. It does not rely on a timing sleep to distinguish a stale event from a replacement descriptor's later readiness event.

## 7. HTTP/1.1 framing, semantics, and client/server loopback

The HTTP/1.1 study order is deliberately simple-to-complex:

1. **Message framing:** 32 request vectors, 18 response vectors, and 4 raw-handoff vectors check framing metadata, incomplete input, body boundaries, trailers, pipelining, EOF, and 101 / CONNECT stop boundaries. The request dispatcher and response parser receive Content-Length and chunked-with-trailer messages one byte at a time. The response parser additionally checks every two-fragment split point for Content-Length, chunked-with-trailer, and close-delimited responses; the fixed/chunked cases retain the exact boundary before a following response, and close-delimited input completes only at EOF. Response framing also checks Transfer-Encoding precedence over Content-Length and identical versus conflicting repeated Content-Length fields.
2. **Message semantics:** 13 independent blocks check semantic chunk decoding, Transfer-Encoding precedence over Content-Length in request and response objects, unsupported transfer-coding chains, malformed/incomplete chunks, and response no-body rules after framing.
3. **Client/server connection integration:** the Plain TCP server facade, Router, HTTP client, interim responses, segmented reads, raw handoff, CONNECT, EOF-delimited responses, and Expect handling are exercised over fresh client connections.

The server-side request/response path is:

```text
client request
  -> Plain TCP listener / network_server
  -> HTTP/1.1 Protocol
  -> application callback
  -> explicit http_router::route()
  -> handler / http_response
  -> network_session::send()
  -> client response
```

The client/server loopback translation unit contains 21 flow scenarios and 53 `_test_case.test` result checks. Each flow uses a fresh client connection and snapshots callback/route counters before issuing its request, so an earlier scenario's callback count cannot shift a later scenario's expected count. The two-request pipelined Expect flow intentionally shares one connection because ordering between the first final response and the successor's 100 Continue is the behavior under test.

### URL-based client request-target

**Scenario:** request `http://127.0.0.1:<port>/client%23section?mode=study#fragment` through `http_client::request(url, ...)`.

**Action:** compose a GET request with the escaped path/query and inspect its serialized request line; then send the URL through the Plain TCP loopback fixture and capture the parsed URI at the server callback.

**Expected:** the serialized origin-form target retains `%23section?mode=study`, the GET query remains in the request-target rather than moving into a form body, and the literal `#fragment` is absent. The server-side URI parser decodes the escaped path octet, so the callback observes `/client#section?mode=study`.

```text
URL input          HTTP client        Request composer        Server
   |                   |                    |                    |
   |-- escaped path -->|                    |                    |
   |                   | locate authority and literal fragment  |
   |                   |-- path without fragment -------------->|
   |                   |                    | preserve escaped spelling
   |                   |                    |-- GET request ---->|
   |                   |                    |                    | decode %23
   |<----------------------------- response --------------------|
   +-- literal fragment is never transmitted
```

The correction is limited to the URL-based HTTP client overload. Caller-composed `http_request` targets remain caller-controlled; general URI grammar, malformed percent escapes, authority parsing, and relative-reference handling remain outside this regression.

The loopback suite covers the Plain TCP HTTP/1.1 facade and client connection behavior only; it is not a TLS HTTP or HTTP/2 interoperability test.

The shared server fixture protects callback metadata with a lock and condition-variable waits. The ordered pipelining case uses a predicate wait to hold the first callback until the test releases it. The raw CONNECT and close-delimited response peers run as separate worker routines with explicit fixture state; their start and join results are included in the corresponding assertions. The split-response scenarios use a bounded timed wait between sends so the client observes distinct response segments.

## 8. HTTP control-output partial progress and failure retirement

HTTP interim and rejection responses use the same Session-owned Send path as application responses, but their failure boundary is owned by the HTTP server callback:

- A successful partial Adapter preparation is progress, not completion. The remaining cleartext stays at the head of `network_stream.send_queue`; prepared bytes move to the Session-owned Wire FIFO and continue through native Send. IOCP completion or epoll writable readiness resumes the same FIFO head.
- The 100 Continue scenario limits each Adapter preparation to a short prefix, waits for the complete interim response, then sends the request body and verifies one application dispatch.
- The 417 scenario applies the same partial preparation while a close-after-flush marker follows the response. The peer must receive the exact complete response before EOF.
- If preparing a 417 control response fails, the HTTP callback queues the Session Abort disposition and returns the Send error. The Network Server treats a failed protocol-header callback as fatal and also checks the queued Abort disposition, including when the request body is incomplete and no completed-message callback exists. It then retires the Session without dispatching the request to the application. A separate 100 Continue case fails the second preparation after a three-byte prefix has been sent; Linux retires on the writable-event error, while Windows retires when the resumed IOCP reservation fails.

```text
Client         HTTP callback      Session       Plain Adapter       Wire FIFO
  |                  |               |                |                |
  |-- Expect ------->|               |                |                |
  |                  |-- send 100/417>|                |                |
  |                  |               |-- prepare ---->|                |
  |                  |               |                |-- enqueue ---->|
  |<-------------------------------------------------------------------|
  |                  |               |-- prepare remaining suffix ---->|
  |<-------------------------------------------------------------------|
  +-- for 417: close-after-flush; close after response drains
```

On preparation failure, the control-response path does not leave an incomplete Expect request waiting for a body:

```text
HTTP control response preparation
          |
          v
       Send succeeds?
        +-- yes: continue FIFO / close-after-flush
        +-- no: queue Session Abort disposition
                    |
                    v
          Network Server observes Abort after header callback
                    |
                    v
          retire Session; do not dispatch incomplete request
```

These tests exercise the HTTP control-output contract over Plain TCP. They do not claim TLS or HTTP/2 control-output interoperability; generic Send FIFO and platform completion behavior remain covered by the Network Session Send group.

## 9. Fixture isolation

- Mutable Session, stream, adapter, socket, and completion fixtures are isolated by test function unless a multi-step transition is the subject (for example, in-flight UDP Peer replacement, one pending IOCP Send followed by abort, or two pipelined HTTP requests on one connection). HTTP/1.1 request-framing vectors deliberately reuse one test-owned shared `http_protocol` definition across scenarios; this verifies that parser progress comes only from each call's supplied bytes. HTTP response vectors use the static call-local response-framing helper and construct no Protocol object. The concurrent-entry regression uses one shared test Protocol subclass across two independent streams.
- The two Datagram Peer failure/configuration scenarios live with Session lifetime and Peer lifecycle tests. The basic Network Stream Read Queue contract lives with Protocol input/dispatch tests; the Send group contains FIFO and transport progression behavior.
- `network_session_test_support.hpp` contains TLS-neutral Network Session access and test hooks only; TLS Adapter socket fixtures are owned by the TLS transport tests. `network_server_lifecycle_test_support.hpp` contains the shared Network Server lifecycle state/socket/callback fixtures.
- `network_server_loopback.hpp` provides a TLS-neutral helper. The lifecycle dispatcher runs its raw-callback and registered-Protocol Plain TCP cases before the more complex admission/shutdown cases; TLS identity and handshake fixtures remain owned by the TLS testcase group.
- The HTTP client/server loopback group reuses one listener to avoid repeating server setup, but each client flow opens a fresh connection and uses local counter baselines. The pipelined Expect sequence is intentionally one two-request scenario.
- Testcase source files use `<hotplace/test/testcase/net/sample.hpp>` as their sole Hotplace include entry point. The current GPT sources contain no `__leave2` inside loops.

## 10. Scope boundaries

These scenarios establish focused source-level regression contracts. They do not by themselves establish:

- exhaustive TCP segmentation or arbitrary network fault coverage;
- full TLS handshake coverage for every adapter and platform;
- HTTP/2 or HTTP/3 end-to-end interoperability;
- identical capabilities across Plain, OpenSSL, and Trial adapters;
- complete QUIC transport behavior.

Use the component documentation for the actual implementation boundaries and the test source for the exact assertions in each scenario.

## 11. Expectation rejection responses

The HTTP/1.1 Protocol parser remains shared and stateless. When an HTTP/1.1 request carries any `Expect` field and its framed body is incomplete, the parser reports a call-local header-ready event without consuming the request prefix. The HTTP server inspects the accumulated request bytes at that callback boundary:

- A syntactically valid `100-continue` expectation receives exactly one interim 100 response.
- A valid but unsupported expectation receives a final 417 response immediately, followed by a close-after-flush disposition.
- A malformed expectation list receives a final 400 response immediately, followed by a close-after-flush disposition.
- If the complete request arrived in the same input batch, the same classification occurs at the completed-request callback boundary, before application routing.

The Plain TCP loopback regression sends only the headers for unsupported and malformed HTTP/1.1 Expect requests (with a nonzero Content-Length) and verifies that the server returns 417 / 400 without waiting for the body. A separate HTTP/1.0 loopback case sends `Expect: 100-continue`, then the body, and verifies that the server ignores the expectation, emits no interim 1xx response, and processes the request once. This follows RFC 2616 §8.2.3's prohibition on sending 100 to an HTTP/1.0 client and the explicit ignore rule in RFC 7231 §5.1.1 / RFC 9110 §10.1.1. These are Plain TCP HTTP/1.x server tests, not TLS or HTTP/2 interoperability claims. See §8 for partial control-output progress and send-error retirement.

## 12. HTTP application response Send-result propagation

`http_response::respond()` owns HTTP response serialization, while `network_session::send()` owns transport queueing and Send progression. The response facade must return the Session Send result to its caller; it must not report success after a failed enqueue / initial Send operation.

**Scenario:** the Plain TCP HTTP/1.1 loopback fixture injects a failure on the first Adapter `prepare_send()` call for an ordinary routed application response.

**Action:** the request reaches the application callback and Router, `http_response::respond()` serializes the response and calls `network_session::send()`. The injected Adapter preparation fails.

**Expected:** `respond()` returns `send_failure` to the application callback; the callback records that error, and the test observes exactly one failed preparation. This distinguishes application-response error propagation from the HTTP-owned 100 / 400 / 417 control-response path in §12.

```text
Client        HTTP callback      Router      Response       Session      Adapter
  |                 |               |            |              |            |
  |-- request ----->|               |            |              |            |
  |                 |-- route ----->|            |              |            |
  |                 |<-- response --|            |              |            |
  |                 |-- respond(Session) ------->|              |            |
  |                 |               |            |-- send ----->|            |
  |                 |               |            |              |-- prepare->|
  |                 |               |            |              |<-- failure|
  |                 |               |            |<-- failure --|            |
  |                 |<-- send_failure ------------|              |            |
  +-- no response bytes are emitted
```

The H1 and H2 branches of `http_response::respond()` both return the result of their Session Send call. This regression executes the H1 Plain TCP path; it does not claim an H2 or TLS response-failure end-to-end test.

## 13. HTTP/1.1 Transfer-Encoding / Content-Length semantic boundary

The framing parser gives a final supported `chunked` transfer coding precedence over `Content-Length` when determining the message boundary. The semantic request and response objects must follow that same boundary: they decode the chunk payload and must not use the conflicting Content-Length value to truncate or extend application content.

**Scenario A — request:** a POST request contains `Content-Length: 1` and `Transfer-Encoding: chunked`, while its chunked payload decodes to `Wikipedia`.

**Scenario B — response:** a 200 response carries the same conflicting framing metadata and chunked payload.

**Action:** each independent semantic test opens its own request or response object using the complete wire message.

**Expected:** both objects expose exactly `Wikipedia` as semantic content. The Content-Length value does not override the chunked framing decision. These cases complement the existing Protocol framing test for TE precedence at a pipelined message boundary; they do not claim support for decoding an unsupported preceding transfer coding such as `gzip, chunked`.

```text
HTTP/1.1 wire message
  Content-Length: 1 + Transfer-Encoding: chunked
          |
          v
protocol framing uses final chunked coding for message boundary
          |
          v
complete message bytes
          |
          v
semantic Request / Response object
          |
          v
decode chunk payload -> expose Wikipedia
```

The two semantic cases remain separate `_test_case.test` assertions in `http1/testcase_http1_message_semantics.cpp`: direct request and response objects decode the body using chunked framing. The server applies the RFC-permitted rejection policy at the Protocol header-ready boundary: when both fields are present, it returns 400 with `Connection: close` before waiting for the body or dispatching the request. The framing parser exposes this as a call-local event; no per-Session Protocol state is introduced. The Plain TCP loopback regression sends only the ambiguous headers and verifies the rejection, connection close, and absence of application dispatch. This does not widen the supported transfer-coding set.


## 14. HTTP Digest Authorization request-target binding

RFC 7616 §3.4.6 requires the Digest `uri` directive to identify the same resource as the request-target. The provider must not verify A2 against a client-supplied URI that differs from the URI parsed from the current request line.

**Scenario 1 — matching target:** the request target and Authorization `uri` both contain `/resource?item=1`.

**Scenario 2 — missing directive:** the request target is present but Authorization omits `uri`.

**Scenario 3 — path mismatch:** Authorization signs `/other?item=1` while the request line targets `/resource?item=1`.

**Scenario 4 — query mismatch:** Authorization signs `/resource?item=2` while the request line targets `/resource?item=1`.

**Action:** every case creates a fresh dummy TCP socket, Network Session, Digest provider, resolver, request, response, challenge nonce/opaque pair, and correctly calculated Digest response. The negative cases therefore isolate URI binding rather than relying on an invalid password or malformed response hash.

**Expected:** the matching request authenticates. A missing or different `uri` returns authentication mismatch before A2 is calculated; a valid hash over a different target must not authenticate the current request.

```text
Digest Authorization       Digest provider       Parsed HTTP request
       |                         |                       |
       |-- uri + response hash ->|                       |
       |                         |-- request-target ---->|
       |                         |<-- parsed target -----|
       |                         | compare exact target  |
       |                         |                       |
       |                  exact target match?
       |                   +-- yes: verify A2 + hash
       |                   |          |
       |                   |          +--> authentication result
       |                   +-- no: mismatch
```

The four isolated cases are registered in `testcase_gpt.cpp` after the HTTP/1.1 integration group and before HTTP/2 frame scenarios. The implementation enforces the RFC MUST-level same-resource binding; the RFC SHOULD-level 400 Bad Request response-code behavior, proxy absolute-form normalization, and HTTP/2 effective-URI reconstruction are not claimed by this bounded test group.


## 15. HTTP Digest cnonce / nonce-count directive validation

RFC 2617 / RFC 7616 define different directive requirements according to the challenge and response profile:

- When Authorization selects a non-empty `qop`, both `cnonce` and `nc` are required. `nc` must be exactly eight hexadecimal digits; upper- and lower-case hexadecimal are accepted.
- A present `cnonce` must be non-empty printable ASCII. A `-sess` algorithm uses `cnonce` in A1 even when the response uses the legacy no-qop formula.
- When the challenge omits qop-options (the RFC 2069 compatibility profile), qop-specific `cnonce` and `nc` directives are forbidden, and a `-sess` algorithm cannot use that profile.
- If a challenge advertises qop-options but the response uses the legacy no-qop formula, a supplied `nc` is still syntax-checked and a `-sess` algorithm still requires `cnonce`.

**Scenario matrix:**

| Scenario | Expected result |
|---|---|
| Valid qop=auth with cnonce and eight-digit nc | Accept |
| Missing, empty, or non-ASCII cnonce with qop | Reject |
| Missing or empty nc with qop | Reject |
| Seven-digit or non-hexadecimal nc | Reject |
| Uppercase hexadecimal nc | Accept |
| Non-hexadecimal nc on no-qop response with qop-options advertised | Reject |
| SHA-256-sess no-qop with qop-options advertised and cnonce | Accept |
| SHA-256-sess no-qop without cnonce | Reject |
| RFC 2069 MD5 no-qop challenge/response | Accept |
| Explicit cnonce or nc when challenge omitted qop-options | Reject |

The test fixture gives each case a fresh socket, Session, resolver, provider, request, response, and challenge. It calculates a matching Digest response hash for the supplied directives; negative cases therefore test directive validation rather than a deliberately wrong password or response hash. The challenge generator omits the `qop` parameter when the configured qop-options string is empty, preserving the distinction between an advertised qop list and the RFC 2069 legacy profile.

```text
Parse Authorization + saved challenge
                |
                v
          qop selected?
          +-- yes: require cnonce + nc
          |          validate printable cnonce and 8-hex nc
          |          valid -> verify Digest response
          |          invalid -> reject
          |
          +-- no: did challenge advertise qop-options?
                     +-- no: cnonce / nc / -sess present?
                     |          +-- yes: reject
                     |          +-- no: verify response
                     +-- yes: validate nc; require cnonce for -sess
                                valid -> verify; invalid -> reject
```

The regression group is dispatched immediately after the Digest request-target binding group. Nonce-count replay detection is tracked separately by Digest nonce-count replay protection; this group validates directive presence and syntax only.

### Digest nonce-count replay protection (HTTP-IG-28)

RFC 7616 §3.4.1 defines `nc` as the number of requests sent with a server nonce and identifies a repeated count as a replay. The default Digest resolver records a count only after the response digest has been verified. The record is stored in the Network Session data and inserted with the key-value container's atomic keep-if-absent operation. Its identity includes the challenge nonce, username, and numeric nonce-count; hexadecimal letter case therefore does not create a second count.

**Scenario matrix:**

| Scenario | Expected result |
|---|---|
| First use of a nonce-count | Accept |
| Repeat the same valid count | Reject |
| Distinct counts arriving out of order | Accept each unseen count |
| Same numeric count with upper/lowercase hexadecimal spelling | Reject the second use |
| Invalid response digest followed by a valid request with the same count | Reject the invalid digest; accept the valid request |
| Two concurrent requests with the same count | Exactly one succeeds |

The isolated cases are implemented in `http1/testcase_gpt_http_digest_replay.cpp` and registered immediately after the Digest directive-validation group. Each request uses the same Session challenge while constructing its own request, response, and resolver. The concurrent case gives each thread independent request/response/resolver objects and uses a condition-variable barrier before both enter the shared provider/Session verification path. This verifies the built-in resolver path; an application-supplied `digest_resolver` callback owns its own replay policy. The legacy no-qop compatibility response has no nonce-count and is outside this check.


## 16. OAuth 2.0 authorization-code binding, expiry, and single-use redemption

RFC 6749 §§4.1.2–4.1.3 require an authorization code to be bound to the client identifier and, when the authorization request included a redirect URI, to the same redirect URI at token exchange. The code is short-lived and must not be successfully redeemed more than once.

The built-in authorization-code path carries the initiating `client_id`, `redirect_uri`, and `state` through the Network Session sign-in state. After successful sign-in, `oauth2_credentials` stores a code record containing the client ID, exact redirect URI, and expiry time. The token handler asks the credential store to validate and consume that record before issuing tokens.

**Scenario matrix:**

| Scenario | Expected result |
|---|---|
| Matching client and redirect URI | First redemption succeeds |
| Replay after successful redemption | Rejected |
| Wrong client, then rightful client | Wrong client rejected; rightful redemption still succeeds |
| Wrong redirect URI, then rightful redirect URI | Wrong URI rejected; rightful redemption still succeeds |
| Zero-lifetime / expired code | Rejected and removed |
| Unknown code | Rejected |
| Legacy unbound code through built-in redemption | Rejected |

Each scenario creates a fresh `oauth2_credentials` instance and registers its own client. The two mismatch scenarios retry with the rightful binding inside the same fixture; this verifies that a failed binding attempt does not consume the code. Credential-store operations are protected by the existing critical-section lock. `consume_grant_code()` checks binding and expiry and removes a successful code while holding that lock, so concurrent redemption attempts cannot both succeed.

```text
Browser       Auth provider       Session       Credential store       Token endpoint
   |                |                 |                 |                     |
   |-- authorize -->|                 |                 |                     |
   |                |-- validate client / redirect --->|                     |
   |                |-- retain client / redirect / state                     |
   |-- sign-in ---->|                 |                 |                     |
   |                |-- issue bound, expiring code ---->|                     |
   |<----------------------- code ---------------------|                     |
   |-- code + client_id + redirect_uri ------------------------------------->|
   |                |                 |                 |<-- consume code ----|
   |                |                 |                 | check expiry/binding
   |                |                 |                 | erase under lock
   |                |                 |                 |-- result --------->|
   +-- tokens only after successful code consumption
```

The six isolated cases are registered immediately after the Digest directive group and before HTTP response semantics. This is direct credential-store lifecycle coverage plus the built-in handler's binding integration; it does not cover PKCE, token-endpoint client authentication or routing, sign-in route method wiring, or token error/status mapping. Duplicate standard request-parameter handling is covered separately in Section 24.


## 17. OAuth 2.0 successful token-response schema

RFC 6749 §5.1 requires successful token responses to include `access_token` and `token_type`. The built-in providers issue bearer credentials, so the token type is `Bearer`; the configured lifetime is serialized as `expires_in`. The response retains `Cache-Control: no-store` and `Pragma: no-cache`. Authorization Code and Password responses include the refresh token returned by the credential store. Client Credentials responses omit the `refresh_token` field, as recommended by RFC 6749 §4.4.3.

**Scenario matrix:**

| Grant | Expected response fields |
|---|---|
| Authorization Code | Non-empty `access_token`, `token_type=Bearer`, `expires_in=3600`, non-empty `refresh_token`, and no-store/no-cache headers |
| Password | The same successful response schema, including the issued refresh token |
| Client Credentials | Required successful response fields and cache headers; no `refresh_token` field |

Every scenario also checks that the misspelled `expire_in`, placeholder `example_parameter`, and OAuth `error` field are absent. Each case creates a fresh router, client registration, request, response, and grant provider. The request opens as HTTP/1.1 POST and seeds the parsed parameter map directly so the assertions isolate grant-handler response serialization rather than token-endpoint routing or query/form-body parsing. Duplicate standard-parameter rejection is exercised separately in Section 24.

```text
Test             Grant handler       Credential store       HTTP response
 |                     |                     |                     |
 |-- token request --->|                     |                     |
 |                     |-- issue tokens ---->|                     |
 |                     |<-- tokens/lifetime -|                     |
 |                     |-- build success fields ----------------->|
 |                     |                     | access_token, Bearer, expires_in
 |                     |                     | Authorization Code / Password:
 |                     |                     |   include refresh_token
 |                     |                     | Client Credentials:
 |                     |                     |   omit refresh_token
 |<---------------- JSON 200 + no-store / no-cache ----------------|
```

The three cases cover successful handler-level response fields and grant-specific refresh-token presence. They do not cover request-target/form-body parsing, endpoint route registration, client authentication, OAuth error/status mapping, PKCE, refresh-token storage/rotation, or peer interoperability. Duplicate standard-parameter rejection is covered separately in Section 24.


### Client Credentials authentication

The Client Credentials token endpoint requires a configured authentication provider. When the grant is registered without `set_token_endpoint_authentication()`, the OAuth dispatcher returns HTTP 401 with `invalid_client` before invoking the grant handler. When configured, the HTTP router resolves the provider before dispatch; missing or rejected credentials stop the request before token issuance.

The resolver callback owns credential verification and must bind the authenticated identity to a supplied `client_id`. The generic authentication provider only establishes whether its configured resolver accepts the request; it does not derive that identity relationship automatically.

Five independent route-level scenarios cover missing endpoint configuration, late authentication configuration after `apply()`, missing credentials, successful resolver authentication for the matching client, and rejection when the requested `client_id` differs from the authenticated identity. The matching/mismatch cases use an application resolver callback as a focused boundary fixture. They do not claim that the built-in Basic credential store is automatically linked to OAuth client registration or that credentials are decoded by the OAuth helper.

## 18. Repeated HTTP field occurrences and field-specific consumption

HTTP field lines are not all interchangeable strings. The shared `http_header` collection separates single-value insertion/replacement (`add()`) from occurrence-preserving parsing (`append()`). `get_all()` returns each stored occurrence in insertion order, `get_list_value()` joins values with comma-space for list-valued fields, and serialization emits every occurrence in original global field-line order.

**Scenario matrix:**

| Scenario | Expected result |
|---|---|
| Repeated custom field and Set-Cookie values | Every occurrence remains separately retrievable and serialized in order |
| Add after existing occurrences | `add()` replaces prior values with one value; `append()` retains occurrences |
| Repeated HTTP/1.1 request fields | The parser retains all lines; Accept-Encoding list values preserve line order |
| Repeated HTTP/1.1 response Set-Cookie | Both cookies remain separate field occurrences |
| Repeated Content-Type | A duplicate singleton field does not enable form-body query interpretation |
| Repeated Authorization | The common credential accessor rejects the ambiguous singleton value |
| Stacked Content-Encoding | Codings are decoded in reverse application order |
| HTTP/2 HEADERS/CONTINUATION | Repeated Set-Cookie values survive fragments; repeated Cookie values remain inspectable and combine with `; ` for application access |
| HTTP/2 PUSH_PROMISE field block | Encode/decode retains repeated Set-Cookie occurrences |
| HTTP/2 response serialization | HPACK response headers retain separate Set-Cookie occurrences |

```text
HTTP/1.1 parser / HTTP/2 field decoder
                 |
                 v
       http_header.append()
                 |
                 v
       ordered occurrence collection
          +-- get_all(): raw occurrences
          +-- get_list_value(): comma-list fields
          +-- HTTP/2 Cookie: join with semicolon-space
          +-- get_headers(): original occurrence order
                 |
                 v
       field-specific consumer
```

The focused cases in `http/testcase_gpt_http_header_fields.cpp` cover eleven HTTP field-occurrence/consumption scenarios: direct occurrence storage and serialization, `add()` replacement after appended values, HTTP/1.1 request and response parsing, duplicate Content-Type handling, repeated Authorization rejection, stacked Content-Encoding decoding, HTTP/2 HEADERS/CONTINUATION preservation, HTTP/2 Cookie combination, PUSH_PROMISE field-block encode/decode, and HTTP/2 response Set-Cookie serialization. The same translation unit also contains two adjacent HPACK malformed-input checks: truncated-literal cursor rollback and HTTP/2 decode-error propagation; these are not additional  field-semantic scenarios. HTTP/2 HEADERS, CONTINUATION, and PUSH_PROMISE decode callbacks use `append()`. The collection preserves raw occurrences; it does not apply comma joining to non-list fields such as Set-Cookie. HTTP field-name case handling and authentication scheme-token case handling remain separate.


## 19. HTTP authentication scheme-token case-insensitivity

HTTP authentication scheme names are case-insensitive. Basic, Digest, and Bearer provider dispatch must compare the complete scheme token without regard to ASCII letter case. The credential data following the scheme is not part of that comparison and must retain its original bytes and case.

The shared `http_authentication_scheme_equal()` helper checks token length and then uses the platform case-insensitive string comparison. Each provider uses it before invoking its resolver. The default Bearer resolver also compares the complete scheme token before looking up the token value.

**Scenario matrix:**

| Scenario | Expected result |
|---|---|
| Mixed-case Basic scheme | Configured Basic resolver is invoked and succeeds |
| Mixed-case Digest scheme | Configured Digest resolver is invoked and succeeds |
| Mixed-case Bearer scheme | Configured Bearer resolver is invoked and succeeds |
| Mixed-case Bearer with configured token | Default resolver finds the exact stored token |
| Mixed-case Bearer with differently cased token value | Authentication fails; token values remain case-sensitive |
| `BearerExtra` scheme token | Rejected as a different complete token; resolver is not invoked |

Each case owns a fresh dummy TCP socket, Network Session, request, response, provider, and resolver. The first three cases use isolated callbacks to prove provider dispatch; the default Bearer cases exercise the credential store and exact token lookup. No live socket exchange, Basic credential decoding, Digest directive semantics, Bearer token cryptographic validation, or OAuth lifecycle behavior is claimed.

```text
Authorization field
       |
       v
extract complete scheme token
       |
       v
Basic / Digest / Bearer? (exact case-insensitive token)
       |
       +-- match: invoke matching resolver
       |             |
       |             v
       |       verify credential unchanged
       |             |
       |             v
       |       authentication result
       |
       +-- different / longer token: reject without resolver
```

The group is registered after repeated HTTP field-occurrence coverage and before HTTP/1.1 client/server loopback. It is separate from HTTP field-name case handling and from Digest directive / Bearer token syntax requirements.


## 20. RFC 6750 Bearer credential syntax and challenge policy

The Bearer provider validates the complete Authorization field before invoking either the application resolver or the built-in credential lookup. RFC 6750 §2.1 requires a case-insensitive `Bearer` scheme, one or more SP octets, and a non-empty `b64token`: ALPHA / DIGIT / `-` / `.` / `_` / `~` / `+` / `/`, followed only by optional `=` padding. Multiple Authorization field occurrences and malformed syntax are rejected before resolver dispatch.

### Scenario / Action / Expected

| Scenario | Action | Expected |
|---|---|---|
| Valid token | Use the full permitted alphabet, trailing padding, mixed-case scheme, and multiple SP | The exact configured token is accepted; token bytes remain case-sensitive. |
| Missing credentials | Omit Authorization and request authentication | HTTP 401 with a Bearer realm challenge and no error attribute. |
| Unknown token | Present a syntactically valid token absent from the default realm map | HTTP 401 with `error="invalid_token"`. |
| Application invalid-token challenge | Callback rejects and supplies a Bearer `invalid_token` challenge | The application challenge is preserved. |
| Callback fallback | Callback rejects a valid token without preparing a challenge | Provider supplies the default `invalid_token` challenge and HTTP 401. |
| Missing separator | Supply `Bearer` without SP and a credential | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Empty credential | Supply `Bearer` followed only by SP | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Illegal token character | Include a character outside the b64token alphabet | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Padding only | Supply one or more `=` with no token body | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Interior padding | Place a token character after `=` | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Extra credential | Add a second whitespace-separated credential token | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| HTAB separator | Use HTAB instead of the required SP separator | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Trailing whitespace | Add whitespace after the token | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Repeated Authorization | Add two Authorization field occurrences | Rejected before resolver dispatch; HTTP 400 / `invalid_request`. |
| Insufficient scope | Application callback prepares HTTP 403 and a Bearer challenge with `error="insufficient_scope"` and `scope` | Provider preserves the application status and challenge; scope evaluation remains application-owned. |
| Different application scheme | Application callback prepares HTTP 403 with a Basic challenge | Provider preserves HTTP 403 and the Basic challenge, then appends a Bearer realm challenge without inventing an error. |

```text
Authorization field occurrences
            |
            v
       exactly one field?
         +-- no: HTTP 400 invalid_request
         +-- yes: parse complete Bearer scheme + SP separator
                     |
                     v
              validate non-empty b64token + padding
                     |
                valid syntax?
                 +-- no: HTTP 400 invalid_request
                 +-- yes: application resolver / default token map
                              |
                         accepted?
                         +-- yes: continue route
                         +-- no: preserve application challenge/status
                                    or HTTP 401 invalid_token
                         insufficient_scope remains HTTP 403
```

The sixteen scenarios are independent. Each creates a fresh dummy TCP socket, Network Session, request, response, provider, and resolver. Malformed cases additionally assert that resolver dispatch does not occur. The group exercises syntax and challenge composition only: it does not verify JWT signatures, token issuer, expiry, audience, cryptographic token integrity, TLS deployment, or a built-in scope engine. Application callbacks own authorization and may supply a specific `insufficient_scope` response.

The group is implemented in `http1/testcase_gpt_http_bearer_syntax.cpp`, declared by its matching header, and registered after the authentication scheme-token tests.

## 21. HTTP/2 request message assembly

The HTTP/2 request-message regression group is registered after the frame compose/read checks. It tests stream-level request assembly rather than frame serialization alone.

### Scenario / Action / Expected

| Scenario | Action | Expected |
|---|---|---|
| Zero-length body | Initial HEADERS carries Content-Length: 0 and END_STREAM | One complete request, no DATA required |
| Multiple DATA frames | Send a body in two DATA frames with a matching Content-Length | DATA content octets are accumulated across frames |
| Repeated Content-Length | Send identical repeated decimal values, then conflicting values in a separate stream | Identical values are accepted; conflicting values reset only that stream |
| No Content-Length | Send DATA and END_STREAM without the field | Request completes without length comparison |
| Padded DATA | Send DATA with Pad Length and padding octets | Only application data octets contribute to Content-Length |
| Trailers | Send trailing HEADERS followed by CONTINUATION after initial headers and DATA | Trailer fields are exposed separately from initial request fields, and publication waits until the trailer block reaches END_HEADERS |
| Short / long body | End below the declared length or exceed it | END_STREAM underrun and immediate overrun produce RST_STREAM / PROTOCOL_ERROR; malformed requests are not published |
| Stream isolation | After one stream is reset, complete another stream on the same session | The later stream remains usable |
| Interleaved streams | Start GET on stream 1 and POST on stream 5, then complete them in reverse order | Request method, URI, headers, and body remain stream-local while HPACK state remains connection-shared and synchronized |
| Malformed length | Supply a non-decimal Content-Length | The stream is reset with PROTOCOL_ERROR |

```text
Initial HEADERS / CONTINUATION
          |
          v
  initial request fields
          |
          +---- Content-Length validation
          |
          v
      DATA frames --------> count application octets only
          |                              |
          |                              +--> overrun: RST_STREAM
          v
  optional trailing HEADERS
          |
          v
   separate trailer fields
          |
          v
       END_STREAM --------> exact length? publish request : RST_STREAM
```

Each scenario creates a fresh HTTP/2 session and HPACK encoder table. Frames within one scenario share the encoder state required for HPACK continuity. The HPACK dynamic table is connection-scoped, not stream-scoped; the decoder commits each decoded field before processing the next field so dynamic indices remain synchronized within a header block. Diagnostic frame dumps show the compressed fragment without decoding it against the live table, so tracing cannot mutate connection state. The regression group is implemented in `http2/testcase_http2_request_message.cpp` and is registered in `testcase_gpt.cpp`; its thirteen scenarios include interleaved GET/POST stream isolation, shared HPACK-table synchronization, and the diagnostic-state guard. It uses the Network testcase umbrella header and does not claim HTTP/2 response framing or general interoperability coverage.

## 22. OAuth authorization redirect validation

RFC 6749 §4.1.2.1 prohibits automatically redirecting the user agent when the supplied redirect URI is missing, invalid, or does not match the client registration. The authorization endpoint validates the exact `client_id` / `redirect_uri` pair before using the URI. A failed check returns a local HTTP 400 response without a `Location` header.

The same rule is applied to the Implicit and unsupported-response-type authorization handlers so an alternate response-type path cannot reintroduce an open redirect. The sign-in handler uses the redirect URI retained in the Session after the initial successful validation.

### Scenario / Action / Expected

| Scenario | Action | Expected |
|---|---|---|
| Unknown client | Send an Authorization Code request with an attacker-controlled redirect URI | Local HTTP 400; no Location header |
| Redirect mismatch | Register one URI and request another | Local HTTP 400; no Location header |
| Missing redirect URI | Omit redirect_uri for a registered client | Local HTTP 400; no Location header |
| Valid Authorization Code request | Use the exact registered URI | Continue to the configured sign-in page |
| Implicit redirect mismatch | Send an Implicit request for an unknown client | Local HTTP 400; no Location header |
| Unsupported response type with invalid redirect | Send an unsupported response type and unknown client | Local HTTP 400; no Location header |
| Unsupported response type with valid redirect | Send an unsupported response type using the exact registered URI | OAuth error redirect uses the registered URI |
| Registered redirect URI with fragment | Attempt authorization using a registered URI containing `#fragment` | Local HTTP 400; no Location header |
| Existing redirect query | Return an authorization error to a URI with an existing query | Preserve existing query and append OAuth parameters with `&` |
| Reserved characters in state | Echo state containing spaces, reserved delimiters, and a literal percent-escape-like sequence | Percent-encode the opaque state value without decoding it |
| Authorization Code success with existing query | Complete sign-in for a redirect URI with a query | Append code/state using `&` and encode state |
| Authorization denial with existing query | Deny sign-in for a redirect URI with a query | Append error/state using `&` and encode state |


Twelve isolated route-level scenarios are appended to `http1/testcase_gpt_http_oauth_authorization_code.cpp` and run within the existing OAuth authorization-code group. They exercise the built-in route dispatch and verify both status and Location behavior; they do not claim browser interoperability or a complete OAuth authorization-server implementation.

## 23. OAuth 2.0 refresh-token lifecycle

RFC 6749 §6 requires a refresh token to be bound to the client to which it was issued. A successful refresh issues a replacement access/refresh pair and retires the old pair; a refresh token must not be accepted again after rotation. The built-in provider requires token-endpoint authentication before route registration and checks the request `client_id` against the stored token owner. The application resolver must bind its authenticated identity to that request identifier.

### Scenario / Action / Expected

| Scenario | Action | Expected |
|---|---|---|
| Rotation and replay | Exchange a valid refresh token, then try the old value again | A new pair is returned; the old access token and refresh token are no longer valid |
| Client binding | Exchange using a different `client_id`, then retry as the owner | Mismatch is rejected without consuming the rightful token |
| Expiry | Exchange a zero-lifetime refresh token | No replacement credentials are returned |
| Revocation | Revoke the access token associated with a refresh token | The refresh token is rejected |
| Access-token-only issuance | Issue a grant without refresh-token support | No hidden refresh-token index entry is retained; access-token revocation still succeeds |
| Missing endpoint authentication | Register the refresh grant without token-endpoint authentication | The dispatcher fails closed with `invalid_client` |
| Missing credentials | Send the request without Authorization | The configured provider returns its Basic challenge |
| Authenticated route | Send a matching authenticated request | The endpoint returns a new access/refresh pair with no-store/no-cache headers |
| Authenticated identity mismatch | Present credentials for one client and name another | Resolver rejects the request before token rotation |
| Concurrent replay | Exchange one refresh token concurrently from two callers | Exactly one rotation succeeds; the other receives no credentials |
| Endpoint replay error | Replay a refresh token after a successful endpoint exchange | The endpoint returns `invalid_grant` with no-store/no-cache headers |

The eleven isolated scenarios are implemented in `http1/testcase_gpt_http_oauth_refresh_token.cpp` and registered after Client Credentials authentication. Six scenarios exercise credential-store lifecycle directly, including concurrent replay; five exercise token-endpoint authentication, dispatch, replay error serialization, and cache headers. The tests use the Network testcase umbrella header and do not claim persistence, cross-process token storage, or external authorization-server interoperability. Duplicate standard-parameter rejection is covered separately in Section 24.

## 24. OAuth 2.0 request-parameter multiplicity

RFC 6749 §§3.1 and 3.2 prohibit including a parameter defined by the specification more than once. Verified Errata EID 5708 clarifies that this rule does not impose a blanket multiplicity restriction on unknown or extension-defined parameters.

The URI parser retains the existing last-value `skey_value` view for compatibility and separately records the occurrence count for each parsed parameter name. When an HTTP request carries an `application/x-www-form-urlencoded` body, those body occurrences are accumulated with the request-target query occurrences, so the OAuth endpoint can detect a standard parameter repeated within either component or across both.

The OAuth dispatcher checks the RFC 6749 authorization-request parameter set (`response_type`, `client_id`, `redirect_uri`, `scope`, and `state`) before provider selection. It checks the token-request parameter set (`grant_type`, `code`, `redirect_uri`, `client_id`, `client_secret`, `username`, `password`, `scope`, and `refresh_token`) before grant selection. Repeated authorization parameters produce `invalid_request` on the registered redirect only when `client_id` and `redirect_uri` are each unique and the pair validates. A repeated or unvalidated redirect target fails locally with HTTP 400 and no Location; an ambiguous repeated `state` is not echoed. Repeated token parameters receive HTTP 400 with `invalid_request` and no-store/no-cache headers. Unknown extension parameters are not rejected by this generic rule.

### Scenario / Action / Expected

| Scenario | Action | Expected |
|---|---|---|
| Authorization standard parameter | Repeat `response_type` with a unique, registered redirect URI | Redirect `invalid_request`; echo only a unique `state` |
| Ambiguous authorization target | Repeat `redirect_uri` | Local HTTP 400; no Location header |
| Ambiguous authorization client | Repeat `client_id` | Local HTTP 400; no Location header |
| Ambiguous authorization state | Repeat `state` with a valid redirect URI | Redirect `invalid_request` without `state` |
| Token grant selector | Repeat `grant_type` in the token query | HTTP 400; JSON `invalid_request`; no provider selected |
| Form-body parameter | Repeat `username` in the form-urlencoded body | HTTP 400; JSON `invalid_request` |
| Query/body collision | Supply `client_id` once in the query and once in the form body | HTTP 400; JSON `invalid_request` |
| Authorization extension parameter | Repeat an unknown extension parameter | Valid authorization flow continues |
| Token extension parameter | Repeat an unknown extension parameter | Valid token grant continues |

The nine isolated route-level scenarios are implemented in `http1/testcase_gpt_http_oauth_parameter_multiplicity.cpp` and registered after the OAuth refresh-token group. They use raw HTTP/1.1 requests so the tests cover parsing, query/form-body aggregation, and OAuth endpoint dispatch rather than manually seeding the key/value map. The parser does not add percent-decoding or normalization of parameter names, and this generic policy does not implement extension-specific multiplicity rules.

```text
HTTP/1.1 request-target query ----+
                                  |
                                  v
                         http_uri parameter parser
                                  ^
                                  |
form-urlencoded request body ----+
                                  |
                                  v
                     key/value view + occurrence counts
                                  |
                    +-------------+-------------+
                    |                           |
                    v                           v
          OAuth authorization endpoint   OAuth token endpoint
          RFC 6749 auth parameter set    RFC 6749 token parameter set
                    |                           |
              duplicate?                    duplicate?
               /     \                       /     \
             yes      no                   yes      no
              |        |                    |        |
           HTTP 400  provider             400 JSON  grant
           no redirect selection         invalid_request selection
```

---
## 25. Related material

- [Network testcase overview](../README.md) — overall Network target dispatch, YAML vectors, HPACK, HTTP/2, and QPACK groups.
- [Network SDK](../../../../sdk/net/README.md) — socket, server, TLS, and HTTP architecture.
- [Network server](../../../../sdk/net/server/README.md) — event, Session, worker, and shutdown orchestration.
- `test/testcase/net/sample.cpp` — executable Network target entry point and harness initialization; invokes `testcase_gpt()`.
- `test/testcase/net/testcase_gpt.cpp` — ordered GPT group dispatcher for Session, Protocol, Send, Server lifecycle, Multiplexer lifecycle, Worker, close retry, platform regressions, and HTTP scenarios, including OAuth refresh-token lifecycle and request-parameter multiplicity.
- `session/testcase_network_session_lifetime.cpp` — manager leases, DTLS/UDP Peer lifecycle, capacity, expiry, and replacement.
- `session/testcase_network_session_protocol.cpp` — Network Stream Read Queue, stateless Protocol classification, parser progress, and registry references.
- `session/testcase_network_session_send.cpp` — Send FIFO, partial progress, Adapter preparation, and Send disposition.
- `session/testcase_network_multiplexer_lifecycle.cpp` — Multiplexer pending-break/operation-lease and UDP startup lifecycle.
- `session/testcase_network_server_lifecycle.cpp` — Plain TCP loopback, admission, Session retirement, and Consumer shutdown.
- `session/testcase_network_server_worker_lifecycle.cpp` — Worker primitives, start/stop, and concurrent close races.
- `session/testcase_network_server_close_retry.cpp` — retryable close and final resource teardown.
- `windows/testcase_network_iocp_lifetime.cpp` and `linux/testcase_network_epoll_fd_reuse.cpp` — platform-specific completion/readiness lifecycle.
- `http1/testcase_gpt_http_oauth_parameter_multiplicity.cpp` — RFC 6749 standard-parameter duplicate rejection across query and form-urlencoded inputs, with extension-parameter compatibility.
- `http1/testcase_http1_message_framing.cpp`, `http1/testcase_http1_message_semantics.cpp`, and `http1/testcase_http1_client_server_loopback.cpp` — HTTP/1.1 framing, body semantics, and connection integration.
- `hpack/testcase_gpt_hpack_decoder.cpp` — independent HPACK malformed-input and dynamic-table contract scenarios.
- `http2/testcase_gpt_http2_hpack_state.cpp` — HTTP/2 connection-scoped HPACK direction and SETTINGS/CONTINUATION scenarios.
- `../http/testcase_http2_frame.cpp` — basic HTTP/2 frame serialization examples.
- `network_session_test_support.hpp`, `network_server_lifecycle_test_support.hpp`, and `network_server_loopback.hpp` — shared test-only access/fixture declarations and TLS-neutral loopback support.
