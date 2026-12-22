## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1108                    │
│ Source base : Revision 1153                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# Network session

## 1. Role

`network_session` binds transport socket state to per-connection buffering and protocol work. It is the unit scheduled between producer and consumer work in `network_server`; it is not the session manager and does not itself define HTTP framing.

## 2. Data Model

### Per-session state

```text
network_session
  ├─ session metadata
  │    ├─ event socket / socket context
  │    ├─ peer address
  │    ├─ priority
  │    └─ platform read buffer (netbuffer_t)
  ├─ _stream  : raw transport input (network_stream)
  ├─ _request : protocol-composed messages (network_stream)
  ├─ retained selected network_protocol
  ├─ optional network_protocol_session
  │    ├─ zero or more owned network_session_data children
  │    └─ ordered opaque output-staging FIFO
  │         ├─ data payloads
  │         └─ close-after-flush / abort markers
  ├─ active transport-output FIFO (plain TCP)
  │    ├─ current item ownership
  │    └─ exact unsent byte offset
  ├─ legacy application/session key-value slot
  ├─ server_socket reference
  └─ current HTTP/2 compatibility state (migration pending)
```

`_stream` and `_request` are both `network_stream` objects but have different roles: `_stream` is the raw transport-input queue, while `_request` stores protocol-composed message units. They are separate buffers because transport read boundaries and protocol message boundaries are not equivalent. Each `network_stream` owns one reference per node remaining in its queue and releases those nodes when the stream is destroyed. Therefore a Session may be safely retired with unread raw bytes or unconsumed composed messages still queued; the stream destructors settle those references when the Session itself reaches final release.

A session is reference-counted because the manager, producer/consumer queue, and callback work can overlap in lifetime. The reference count protects object lifetime; it does not replace correct ordering of manager deregistration, multiplexer unbinding, and socket release.

### Stream versus datagram session identity

The session identity model differs by transport:

- **TCP/TLS:** the stream session is associated with the accepted event socket and its peer/socket context.
- **Plain UDP:** the listener session is keyed by the shared listening socket; datagram peer addresses travel with queued input rather than creating a TCP-like session per peer.
- **DTLS:** peer-specific security state is tracked separately from the listener-level datagram session, using a peer-address-derived cookie and a dedicated datagram-session map.

The creation and lookup operations that establish these identities are described in Behavior Model.

## 3. Behavior Model

### Accepted stream connection

```text
server_socket accept / successful TLS accept
  -> network_session_manager::connected(event_socket, peer, ...)
  -> allocate network_session(server_socket)
  -> apply configured TCP buffer size
  -> network_session::connected(...)
       store socket context + peer address
  -> register/bind session with multiplexer
  -> producer can find session by event socket
```

The session manager serializes map operations under its session lock. A successful lookup increments the session reference before returning it to producer/consumer work. Duplicate registration for the same event socket is rejected rather than silently replacing an existing stream session.

The returned pointer's ownership depends on the operation; the manager API does not give every output pointer the same reference contract:

| Operation | Reference returned | Caller obligation |
|---|---|---|
| `connected()` | The initial reference remains owned by the manager while the entry is registered. The output pointer is borrowed during setup. | Do not release this pointer as though it were an additional caller reference. |
| `find()` / `operator[]` | Adds one reference while holding the manager lock. | Release exactly once after the lookup work finishes. |
| `ready_to_close()` | Removes the entry and transfers the manager-owned reference to the caller. | Release exactly once after unbind and disconnect handling. |
| `get_dgram_session()` / `get_dgram_cookie_session()` | Adds one caller reference in addition to the map-owned reference. | Release exactly once after the datagram operation. |

This distinction is important at the accept boundary: `session_accepted()` uses the borrowed pointer returned by `connected()` while the manager's registration reference keeps it alive. The normal producer lookup has a separate temporary reference.

### Producer to consumer

```text
read event/completion
  -> session_manager.find(event socket)
  -> network_session::produce(queue, ...)
  -> choose stream or datagram path by socket type
       stream: read bytes (TLS may repeat SSL reads)
       datagram: retain peer address with received datagram
  -> _stream.produce(bytes, peer-if-present)
  -> schedule session by its priority
  -> network_session::consume(protocol_group, ...)
  -> _stream.read(protocol_group, _request)
  -> completed protocol units become available in _request
  -> consumer callback
```

The Linux producer path reads into the session's configured buffer; the Windows completion path can supply the transferred bytes and size. For TLS stream sockets, the session uses the socket wrapper's readiness/read mode and drains available SSL plaintext before scheduling the session. `produce()` buffers transport data; it does not promise that one invocation equals one request. The stream/protocol layer owns message boundaries.

### Datagram and DTLS session lookup

Plain UDP input retains the peer address with the datagram but uses the listener-level session keyed by the shared listening socket. It does not allocate a TCP-like connected session for every sender.

For DTLS, `get_dgram_cookie_session()` derives a cookie from the peer address and checks `_dgram_session_map` for the corresponding peer-specific session. If no session exists, the manager creates and opens the DTLS session state, then advances the handshake through the DTLS path. This peer-specific security session is distinct from the listener-level datagram session.

### QUIC boundary in the generic session manager

The current header declares `quic_session_map_t` and `get_quic_session()`, and its class comment mentions separate QUIC lookup. However, the inspected `network_session_manager.cpp` does not define `get_quic_session()`, does not insert or look up entries in a QUIC map, and its `shutdown()` releases only `_session_map` and `_dgram_session_map`. Treat this as an incomplete declaration in the generic manager, not evidence that `network_server` currently manages QUIC sessions through this class. QUIC packet/session lifecycle must be followed through its separate implementation path.

### Send path

`send()` on plain TCP copies bytes into the Network Session's active output FIFO, then attempts to write the head item. A successful short write advances only the confirmed byte count; the remaining suffix stays at the head with its exact offset, ahead of later items. `flush_output()` resumes that FIFO when the transport becomes writable. TLS adapters and datagram output retain their existing paths in this increment; `sendto()` continues to supply an explicit peer address and is not routed through the stream FIFO. The Network layer does not construct HTTP or other application framing.

### Protocol output staging

A stateful Protocol can stage opaque output items on `network_protocol_session`. The queue preserves enqueue order and supports individual `take_output()` or ownership-preserving bulk transfer with `take_output_queue()`:

```text
Protocol parser / application callback
              |
       enqueue_output(bytes)
              |
              v
  network_protocol_session
       ordered FIFO queue
        /             \
   data item       control marker
        |          /           \
        |   close_after_flush   abort
        \          |           /
         \         |          /
             take_output()
                  |
          ownership transfers
                  v
       Network output pump / caller
                  |
       adapter-specific write progress
```

- `enqueue_output()` copies the supplied bytes; the Protocol Session owns the queued copy. The Network layer treats payload bytes as opaque.
- `queue_close_after_flush()` appends a marker after previously queued data and rejects later enqueue operations. The eventual output pump must wait until all preceding transport output has drained before closing.
- `queue_abort()` discards items that have not yet been taken and replaces them with one abort marker. It cannot revoke an item already transferred to the output pump.
- `take_output()` transfers one item; `take_output_queue()` splices the staged FIFO into the Network Session without copying payload buffers.
- For plain TCP, the Network Session owns the active FIFO and tracks the exact unsent offset. `flush_output()` resumes from that offset and preserves FIFO ordering across short writes.
- TLS ciphertext retention and epoll/IOCP writable completion integration remain subsequent gates; this increment does not claim asynchronous completion for TLS adapters.


For the plain-TCP path, the transfer and continuation boundary is:

```text
network_protocol_session staging FIFO
             |
      take_output_queue()
       (list::splice)
             |
             v
network_session active FIFO
       [front item + offset]
             |
       server_socket::send()
       short write: offset += cbsent
             |
       flush_output() on writable progress
             |
             v
       next item, in FIFO order
```

The writable-progress caller is deliberately explicit here. The epoll writable-interest and IOCP overlapped-send integrations are later TG-02-04 increments; this gate establishes the queue and continuation contract without claiming those event paths are already connected.

The distinction between Protocol output and transport progress is intentional: a Protocol creates opaque application bytes, while the selected socket adapter is responsible for TLS record generation and any ciphertext that remains unwritten.

### Lifetime and close

```text
manager.find(stream socket) -> addref -> producer work -> release
manager-held reference remains in _session_map
session_closed()
  -> ready_to_close(socket): erase lookup entry, return manager-held pointer
  -> multiplexer unbind
  -> mux_disconnect callback
  -> release manager-held reference
other in-flight references -> release independently
```

`find()` increments the reference count while holding the manager lock. `ready_to_close()` removes the map entry under the same lock but does not itself release the returned session; `session_closed()` unbinds the socket, dispatches the disconnect callback, and then releases that manager-held reference. Removing the entry prevents later normal lookups from acquiring the session through that key, but it does not invalidate references already held by in-flight work.

The consumer callback receives `network_session*` as a borrowed pointer backed by the queue reference transferred by `event_queue.pop()`. It remains valid through synchronous callback dispatch; an application that retains the pointer after callback return must call `addref()` during the callback and later pair it with `release()`. The consumer releases its queue reference after all completed buffers have been dispatched.

The manager destructor calls `shutdown()`, which releases entries in both `_session_map` and `_dgram_session_map` and clears the maps. `network_server::close()` does not call this method directly: the manager cleanup occurs as the context is deleted, after the explicit worker-stop, protocol-registry, server-socket-reference, and multiplexer-close steps. This order matters when reading lifetime behavior; the reference count protects object lifetime, while the server coordinates lookup removal and transport deregistration.

On Windows, each `ready_to_read()` submission acquires an additional Session reference before calling `WSARecv` or `WSARecvFrom`. A synchronous submission failure rolls that reference back immediately; a successful or pending submission transfers the reference to the IOCP completion path. The completion handler releases it once after processing the completion, including failed/canceled completions. The `OVERLAPPED`, receive flags, and `WSARecvFrom` address-length storage are embedded in `netbuffer_t`, so they remain valid for the operation's lifetime.

When a stream Session is closed, `session_closed()` retires the adapter-owned socket context independently from the Session object's final release. On Windows it first closes the native socket with `socket_context_t::close_fd(true)` to cancel a pending receive. The outstanding IOCP operation count keeps the `socket_context_t` and embedded `OVERLAPPED` alive until the completion is consumed; `complete_io_operation()` then detaches and closes the adapter context exactly once. On Linux epoll, no overlapped operation remains, so the adapter context is closed directly after the disconnect callback. A retained Session reference may keep the Session object alive after its transport context has been closed. The server-wide shutdown path also tracks all receive submissions in the shared network context. After manager-owned Sessions are retired, it keeps IOCP producer workers active until every completion has passed through `complete_io_operation()` and the context-wide outstanding count reaches zero. This includes operation references belonging to Sessions removed from the manager before shutdown. Linux epoll has no overlapped operation queue and does not use this barrier.

### Reference lifetime regression checks

`test/testcase/net/gpt/session/testcase_network_session_lifetime.cpp` (`testcase_network_session_lifetime()`) exercises the real `network_session` and manager types with a lightweight test socket:

1. Register a session, acquire a `find()` reference, remove the manager entry, and release the transferred manager reference. The session must remain alive until the lookup reference is released.
2. Queue a session, remove its manager entry, and release the manager reference. The queue reference must keep it alive through consumer delivery; a simulated callback `addref()` must keep it alive after the consumer releases the queue reference, until the callback's later `release()`.
3. On Windows, loopback TCP tests exercise `WSARecv` success and socket-close cancellation. They release the initial Session reference while the operation is pending, then verify that the completion identifies the still-live Session and that releasing the operation pin permits destruction.
4. On Windows, equivalent loopback UDP tests exercise `WSARecvFrom` success and cancellation, including the persistent peer-address length storage.

These deterministic checks cover manager/lookup/queue/callback ownership plus the stream and datagram IOCP operation pins. The test-side retirement diagram is maintained in `test/testcase/net/gpt/session/testcase_network_session_lifetime.cpp`. Linux stale-event/FD-reuse behavior is exercised separately by `testcase_network_epoll_fd_reuse()` in `test/testcase/net/gpt/linux/testcase_network_epoll_fd_reuse.cpp`: it queues two loopback TCP readiness events, retires one registration, reuses its numeric fd for a replacement connection, and verifies that the old event cannot be delivered as readiness for the replacement descriptor registration. The server-wide IOCP completion drain is coordinated by `network_server::close()`; its runtime verification is recorded with the server shutdown regressions.

### Protocol binding and Session extensions

`network_session::bind_protocol()` retains one selected `network_protocol` and asks its factory for an optional `network_protocol_session`. A stateless Protocol returns a null Protocol Session; a stateful Protocol returns a newly allocated object exclusively owned by the Network Session. Rebinding the same Protocol is idempotent; binding a different Protocol is rejected. The Network Session destroys its Protocol Session before releasing the retained Protocol reference.

A Protocol Session owns its subordinate `network_session_data` children. `add_session_data()` transfers ownership only on success; `remove_session_data()` detaches and destroys the exact child after releasing the collection lock; `clear_session_data()` destroys all remaining children. The child collection is allocated only when the first item is added.

For stream Sessions, `network_session::consume()` selects a Protocol from queued raw bytes, binds it once, and routes later messages through the retained Protocol even after registry removal. It passes the optional Protocol Session to the session-aware `read_stream()` overload. `network_protocol_session::process()` serializes parser calls for that binding; the base session-aware overload delegates to the legacy parser signature so existing stateless and legacy Protocol implementations remain compatible. The parser reports `protocol_state_t` progress and an exact consumed byte prefix for `complete`; incomplete states retain all input, while trailing bytes after a completed message remain queued for the next framing pass. UDP/DTLS still use the existing per-datagram selection path; peer identity must be carried into the processing contract before a shared listener can safely bind peer-specific state. The existing `get_session_data()` application key/value slot remains a separate compatibility value, and `get_http2_session()` remains the HTTP/2 compatibility path pending migration into an HTTP-specific Protocol Session.

### Real-code example: session as the application send boundary

In `test/applet/tlsserver/run_server.cpp`, the consumer callback receives `network_session` from `data_array[3]`. On `mux_read`, it calls `session->send((char*)buf, bufsize)` rather than writing to a separately managed native socket. `test/applet/httpserver2/run_server.cpp` similarly calls `response.respond(session)` after routing a completed request.

```text
multiplexer event -> session lookup/reference -> consumer callback
  -> raw echo: session.send(bytes)
  -> HTTP:     response.respond(session)
```

This shows why the session abstraction matters: the caller submits application data through the active session, while socket/backend and protocol-specific transport work remain below that boundary.

## 4. Relationships
- `network_session.hpp/.cpp` — session lifecycle, buffering, reference counting, and send path.
- [Network server](README.md) — manager, workers, and event lifecycle.
- [Network server execution model](network-server-model.md) — orchestration path.
- [Network stream and protocol](network-stream-and-protocol.md) — raw bytes to framed messages.
- [Basic socket layer](../basic/README.md) — transport backend and socket contract.
- [DTLS record arrangement](../tls/dtls_record_arrange.md), [DTLS publisher](../tls/dtls_record_publisher.md), [QUIC packet publisher](../tls/quic_packet_publisher.md), and [TLS session support](../tls/session/README.md).
- `sdk/net/http/` — HTTP/2 state and HTTP message semantics layered above generic session buffering.

## 5. References
No external references are currently listed.


## 6. Coordinated retirement

A stream Session has two distinct lifetime boundaries:

- **Lookup admission:** while registered, `network_session_manager::find()` acquires a reference under `_session_lock`. `ready_to_close()` uses the same lock to close admission and transfer the manager-owned reference.
- **Object destruction:** the Session remains allocated until all lookup, queue, callback, and asynchronous-I/O references have been released.

`ready_to_close()` marks an individual stream Session as retiring before removing its map entry. During server shutdown, `network_session_manager::take_all_for_retirement()` applies the same transition to every remaining entry in both the primary and peer-keyed datagram maps, then transfers those manager-owned references to the shutdown caller. This makes shutdown retirement a single ownership transfer rather than a bare map clear/release. The server emits one `mux_disconnect` callback for each remaining stream Session; shared UDP and peer DTLS Sessions have no per-peer connection-disconnect callback. The retirement state is serialized by the Session lock with producer admission, IOCP read re-arming, synchronous send/sendto operations, descriptor reads used by server close callbacks, and OS-handle closure. During ordinary per-Session retirement while the server is running, work already queued for the consumer may still drain while its queue reference remains valid; it cannot initiate a new transport send after retirement. During server-wide shutdown, the server instead stops producers, joins consumers after allowing an in-flight callback to return, and explicitly discards entries still pending in `event_queue`. The queue clear releases each remaining queue reference once, before protocol registrations are cleared. This prevents a valid object reference from being mistaken for permission to start new socket work and makes the shutdown discard policy distinct from ordinary Session retirement.

```text
manager.find() / operation acquires reference
          |
          v
      ACTIVE Session ---- new I/O admitted
          |
          | ready_to_close() under manager lock
          v
    RETIRING Session ---- no new producer/read-arm/send admission
          |
          +---- existing queue/callback/I/O references drain
          |
          v
      pending IOCP completion consumed -> adapter closes socket context once
      final Session reference release -> destructor
```

The Windows completion reference remains independent: retirement closes the native socket to cancel pending I/O, while the operation reference preserves the Session and embedded OVERLAPPED. The adapter-owned `socket_context_t` is detached and closed once the outstanding completion count reaches zero; the Session object may remain alive under unrelated lookup or application references. On epoll, no overlapped operation is pending, so the adapter context is closed during `session_closed()`. Server-wide shutdown additionally distinguishes accepted stream descriptors from borrowed datagram listener descriptors: stream retirement closes the accepted native socket to cancel pending I/O, while shared UDP/DTLS adapter-context retirement invalidates the borrowed descriptor atomically with the RETIRING transition, before a concurrent completion can destroy the context; it releases only adapter state and does not force-close the listener descriptor a second time. Pending IOCP operations continue to pin their Session and adapter context until their completion is consumed.
