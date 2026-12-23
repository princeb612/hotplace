## Publication

```text
hotplace source tree
Edition 2 · Revision 1155
Source Basis Revision: 1155
Documented with GPT-6
— Network Session, Protocol, server lifecycle, and HTTP/1.1 client/server test scenarios
```

# Network GPT Testcases

## 1. Purpose and scope

The `gpt/` testcase tree contains focused regression scenarios for the shared Network Server / Session architecture, platform event lifetimes, and HTTP/1.1 integration. It is arranged as a study path: start with Session and Datagram Peer lifetime, follow the shared stateless Protocol input path and exact-prefix dispatch, examine Send queue ownership, then study direct Multiplexer behavior, Network Server admission and Session retirement, Worker start/stop, retryable close, and platform-specific completion/readiness. HTTP/1.1 progresses from message framing to semantic body decoding and client/server connection integration.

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

This is a learning progression, not a dependency between test functions. The HTTP/1.1 groups run later in this order: `testcase_http1_message_framing()`, `testcase_http1_message_semantics()`, then `testcase_http1_client_server_loopback()`.

| Order | Source | Scenarios | Study focus |
|---|---|---:|---|
| 1 | `session/testcase_network_session_lifetime.cpp` | 16 functions | Session manager lookup/callback leases, retirement, DTLS peer unregister and handshake rollback, concurrent peers, UDP peer isolation/capacity, expiry, replacement, parser-failure isolation, and server-conf option propagation. |
| 2 | `session/testcase_network_session_protocol.cpp` | 10 functions | Network Stream Read Queue contract, standalone `network_protocol_session` child-data ownership, shared stateless Protocol classification, accumulated-buffer parser progress, registry reference lifetime, exact-prefix/suffix delivery, and retry after downstream failure. |
| 3 | `session/testcase_network_session_send.cpp` | 9 functions (7 shared, 1 Linux-only, 1 Windows-only) | Plain TCP partial writes, native Wire FIFO progression, asynchronous buffer leases, generic Adapter preparation, and Send disposition. TLS Adapter assertions are in the TLS target. |
| 4 | `session/testcase_network_server_lifecycle.cpp` | 14 functions + Plain TCP loopback | Plain callback and registered-Protocol loopback, late-admission rejection, callback-gated Session retirement, in-flight accept-control handler replacement, eight-client concurrent admission using mutexes and threads, Consumer queue/callback settlement, Multiplexer quiescence, and IOCP completion drain. |
| 5 | `session/testcase_network_multiplexer_lifecycle.cpp` | 3 functions | Pending-break delivery with concurrent test execution, operation-lease retirement, and UDP start/Receive-rearm synchronization using mutexes and threads. |
| 6 | `session/testcase_network_server_worker_lifecycle.cpp` | 14 functions | Producer/Consumer signal-failure retry, partial Worker startup, and start-versus-close races coordinated with mutexes and threads. |
| 7 | `session/testcase_network_server_close_retry.cpp` | 5 functions | Listener-close failure, no duplicate disconnect delivery, preserved Session drain ownership during concurrent close, final Multiplexer close retry, and final resource teardown. |
| 8 | `windows/testcase_network_iocp_lifetime.cpp` | 9 functions | Pending Receive/Send ownership, re-arm exclusion, FIFO ordering, completion barriers, submission failure, cancellation, and abort while Send is pending. |
| 9 | `linux/testcase_network_epoll_fd_reuse.cpp` | 3 functions | Stale event rejection after descriptor reuse, writable-interest transitions, and event-batch ordering. |

### Multiplexer event-loop boundary

The pending-break scenario runs a second test caller concurrently so a Controller registration can overlap a pending break. Mutexes coordinate the shared test state; the Multiplexer remains an event-loop abstraction.

```mermaid
sequenceDiagram
    participant Test as Test caller
    participant Helper as Test thread
    participant Controller as Multiplexer Controller
    Test->>Controller: create active registration
    Test->>Controller: queue pending break
    Test->>Helper: start helper
    Helper->>Controller: create concurrent registration
    Helper-->>Test: ready semaphore
    Test->>Controller: break active registration
    Test->>Controller: repeat pending break
    Test->>Helper: release semaphore
    Helper->>Controller: close its registration
```

**Expected:** the pending break is delivered to the late registration without stopping the unrelated active loop; after the helper closes its registration, a later registration starts unbroken. The Multiplexer remains an event-loop abstraction throughout.
The Network Server lifecycle sequence is intentionally layered. The table above follows the `testcase_gpt.cpp` group-dispatch order; the diagram below follows the conceptual ownership/lifetime progression:

```mermaid
flowchart TD
    MPX["Multiplexer: pending break and operation leases"] --> ADMIT["Network Server: Accept / admission"]
    ADMIT --> SESSION["Session registration and Consumer callbacks"]
    SESSION --> RETIRE["Session retirement after callback / Multiplexer quiescence"]
    RETIRE --> WORKER["Producer / Consumer Worker stop and join"]
    WORKER --> RETRY["Retryable close and final resource teardown"]
    RETRY --> PLATFORM["IOCP completion or epoll readiness boundary"]
```

The lifecycle group runs Plain TCP loopback before admission and shutdown cases. The eight-client admission regression holds the first accept-control callback until all client-side `connect()` calls complete, then verifies distinct Session keys plus one matching disconnect and accepted-context close per client. This tests concurrent client requests and serialized admission; it does not claim overlapping server-side accept callbacks.

### Concurrent connection admission

The admission regression creates eight client-caller states and runs them on separate threads. A mutex protects the shared ready count and coordinates a barrier before the clients call `connect()`, making the connection requests overlap.

```mermaid
sequenceDiagram
    participant Main as Test main
    participant C1 as Client caller 1
    participant C8 as Client caller 8
    participant Server as Network Server
    Main->>C1: start thread
    Main->>C8: start thread
    C1-->>Main: ready
    C8-->>Main: ready
    Main->>C1: release shared barrier
    Main->>C8: release shared barrier
    C1->>Server: connect()
    C8->>Server: connect()
    Server-->>Main: accept-control gate observes all requests
    Main->>Server: release accept-control callback
```

**Expected:** the server publishes distinct Session keys for the concurrent requests and later delivers one disconnect / accepted-context close for each client. Mutexes and threads coordinate the concurrent client callers; server-side accept-control callbacks remain serialized.
### Callback lifetime and handler replacement

The callback regressions use separate threads to exercise two different boundaries. The Session-retirement case blocks `mux_connect`, starts `retire_session()` on another thread, and verifies that retirement cannot complete until the callback gate is released. The handler-replacement case keeps the first accept-control callback blocked while another thread installs a replacement; after releasing the first callback, a second connection must reach the replacement handler.

```mermaid
sequenceDiagram
    participant Event as Network callback
    participant Test as Test caller
    participant Helper as Test thread
    participant Server as Network Server
    Event->>Event: enter callback and block
    Test->>Helper: start retirement / replacement
    Helper->>Server: retire Session or replace handler
    Test->>Test: assert expected in-flight boundary
    Test->>Event: release callback gate
    Event-->>Server: callback returns
    Server-->>Helper: retirement completes / replacement remains installed
```

**Expected:** Session retirement waits for callback completion; handler replacement can be installed while the old callback is in flight, and subsequent accepts use the new handler. Mutexes protect fixture state while threads exercise the concurrent operations.
### Worker start/close boundary

The Producer and Consumer race scenarios deliberately pause `thread::start()` before the OS Worker is created. A separate thread calls `network_server::close()` while startup admission is still held. The test hook waits for the close request, allows the close path to reach its listener boundary, and verifies that listener retirement has not passed the in-flight startup. Once the hook returns, the Worker is created and shutdown must join it before releasing the listener and Server Socket.

```mermaid
sequenceDiagram
    participant Test as Test caller
    participant Hook as thread::start hook
    participant Close as Closer thread
    participant Server as Network Server
    Test->>Hook: start() enters test hook
    Hook-->>Close: start_entered
    Close->>Server: close()
    Close-->>Hook: close_started
    Hook->>Hook: verify listener close is still blocked
    Hook-->>Test: return success
    Test->>Server: complete Worker startup
    Server-->>Close: join Worker and finish close
```

**Expected:** close cannot retire the listener while startup admission is paused; after startup completes, close joins the new Worker and releases listener / Server Socket ownership exactly once. Mutexes protect the shared lifecycle state while threads coordinate startup and close.

TLS-Accept shutdown quiescence and failed TLS socket close retry are deliberately not part of the Net lifecycle group. They are registered in the TLS Network Server transport group, where the TLS handshake/Accept fixtures and TLS Adapter assertions are owned.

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

1. **Message framing:** 32 request vectors, 14 response vectors, and 4 raw-handoff vectors check framing metadata, incomplete input, body boundaries, trailers, pipelining, EOF, and 101 / CONNECT stop boundaries.
2. **Message semantics:** 11 independent blocks check semantic chunk decoding, unsupported transfer-coding chains, malformed/incomplete chunks, and response no-body rules after framing.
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

The client/server loopback translation unit contains 14 flow scenarios and 43 `_test_case.test` result checks. Each flow uses a fresh client connection and snapshots callback/route counters before issuing its request, so an earlier scenario's callback count cannot shift a later scenario's expected count. The two-request pipelined Expect flow intentionally shares one connection because ordering between the first final response and the successor's 100 Continue is the behavior under test.

The loopback suite covers the Plain TCP HTTP/1.1 facade and client connection behavior only; it is not a TLS HTTP or HTTP/2 interoperability test.

## 8. Fixture isolation and build integration

- Mutable Session, stream, adapter, socket, and completion fixtures are isolated by test function unless a multi-step transition is the subject (for example, in-flight UDP Peer replacement, one pending IOCP Send followed by abort, or two pipelined HTTP requests on one connection). HTTP/1.1 request-framing vectors deliberately reuse one test-owned shared `http_protocol` definition across scenarios; this verifies that parser progress comes only from each call's supplied bytes. HTTP response vectors use the static call-local response-framing helper and construct no Protocol object. The concurrent-entry regression uses one shared test Protocol subclass across two independent streams.
- The two Datagram Peer failure/configuration scenarios live with Session lifetime and Peer lifecycle tests. The basic Network Stream Read Queue contract lives with Protocol input/dispatch tests; the Send group contains FIFO and transport progression behavior.
- `network_session_test_support.hpp` contains TLS-neutral Network Session access and test hooks only; TLS Adapter socket fixtures are owned by the TLS transport tests. `network_server_lifecycle_test_support.hpp` contains the shared Network Server lifecycle state/socket/callback fixtures.
- `network_server_loopback.hpp` provides a TLS-neutral helper. The lifecycle dispatcher runs its raw-callback and registered-Protocol Plain TCP cases before the more complex admission/shutdown cases; TLS identity and handshake fixtures remain owned by the TLS testcase group.
- The HTTP client/server loopback group reuses one listener to avoid repeating server setup, but each client flow opens a fresh connection and uses local counter baselines. The pipelined Expect sequence is intentionally one two-request scenario.
- Testcase source files use `<hotplace/test/testcase/net/sample.hpp>` as their sole Hotplace include entry point. The current GPT sources contain no `__leave2` inside loops.
- Existing CMake globs include `gpt/*.cpp`, `gpt/session/*.cpp`, and the platform-specific `gpt/windows/*.cpp` / `gpt/linux/*.cpp` sources. They do not use `CONFIGURE_DEPENDS`; after adding or renaming a testcase translation unit, rerun the existing CMake configure step so the generated project refreshes its source list. No CMake/build-system change is part of this organization batch.

## 9. Scope boundaries

These scenarios establish focused source-level regression contracts. They do not by themselves establish:

- exhaustive TCP segmentation or arbitrary network fault coverage;
- full TLS handshake coverage for every adapter and platform;
- HTTP/2 or HTTP/3 end-to-end interoperability;
- identical capabilities across Plain, OpenSSL, and Trial adapters;
- complete QUIC transport behavior.

Use the component documentation for the actual implementation boundaries and the test source for the exact assertions in each scenario.

## 10. Relationships

- [Network testcase overview](../README.md) — overall Network target dispatch, YAML vectors, HPACK, HTTP/2, and QPACK groups.
- [Network SDK](../../../../sdk/net/README.md) — socket, server, TLS, and HTTP architecture.
- [Network server](../../../../sdk/net/server/README.md) — event, Session, worker, and shutdown orchestration.
- `test/testcase/net/sample.cpp` — executable Network target entry point and harness initialization; invokes `testcase_gpt()`.
- `test/testcase/net/testcase_gpt.cpp` — ordered GPT group dispatcher for Session, Protocol, Send, Server lifecycle, Multiplexer lifecycle, Worker, close retry, platform regressions, and HTTP scenarios.
- `session/testcase_network_session_lifetime.cpp` — manager leases, DTLS/UDP Peer lifecycle, capacity, expiry, and replacement.
- `session/testcase_network_session_protocol.cpp` — Network Stream Read Queue, stateless Protocol classification, parser progress, and registry references.
- `session/testcase_network_session_send.cpp` — Send FIFO, partial progress, Adapter preparation, and Send disposition.
- `session/testcase_network_multiplexer_lifecycle.cpp` — Multiplexer pending-break/operation-lease and UDP startup lifecycle.
- `session/testcase_network_server_lifecycle.cpp` — Plain TCP loopback, admission, Session retirement, and Consumer shutdown.
- `session/testcase_network_server_worker_lifecycle.cpp` — Worker primitives, start/stop, and concurrent close races.
- `session/testcase_network_server_close_retry.cpp` — retryable close and final resource teardown.
- `windows/testcase_network_iocp_lifetime.cpp` and `linux/testcase_network_epoll_fd_reuse.cpp` — platform-specific completion/readiness lifecycle.
- `testcase_http1_message_framing.cpp`, `testcase_http1_message_semantics.cpp`, and `testcase_http1_client_server_loopback.cpp` — HTTP/1.1 framing, body semantics, and connection integration.
- `network_session_test_support.hpp`, `network_server_lifecycle_test_support.hpp`, and `network_server_loopback.hpp` — shared test-only access/fixture declarations and TLS-neutral loopback support.
