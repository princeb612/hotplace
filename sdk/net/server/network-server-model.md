## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1106                    │
│ Source base : Revision 1151                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# Network server execution model

## 1. Role

This document focuses on `network_server` worker orchestration and lifecycle. Read it with [network_session.md](network_session.md) for per-connection state and [network-stream-and-protocol.md](network-stream-and-protocol.md) for byte buffering and protocol framing.

## 2. Data Model

### Shared context

`network_multiplexer_context_t` is the object shared by event, accept, producer, TLS-accept, and consumer routines. It carries the listening socket and selected `server_socket`, multiplexer handle, callback and user parameter, event concurrency, worker groups, pending accept queue and lock, active TLS-accept socket registry, shutdown-admission lock/state, IOCP outstanding-receive count and completion signal, priority event queue, `network_session_manager`, and `network_protocol_group`. It is coordination state rather than the state of an individual connection.

### Queues and worker groups

| State | Purpose | Data crossing the boundary |
|---|---|---|
| `accept_queue` | Holds accepted TCP sockets while secure acceptance is pending | accepted socket and peer address |
| `event_queue` | Schedules sessions for consumer processing | referenced `network_session`, ordered by priority |
| producer workers | Read transport data and append it to a session stream | bytes plus optional peer address |
| consumer workers | Frame queued bytes and dispatch completed messages | session, protocol group, request stream |
| TLS-accept workers | Run the secure accept/handshake stage | queued socket -> secure socket context/session |

The implemented server paths use `multiplexer_epoll` on Linux and `multiplexer_iocp` on Windows. A kqueue class/reference exists, but should not be treated as evidence of a supported macOS/BSD server path.

The configuration keys include event, TLS-accept, producer/network, and consumer counts, plus TCP/UDP buffer sizes. Without an explicit configuration, `network_server::open()` uses event concurrency 1024, TLS-accept concurrency 1, producer concurrency 1, and consumer concurrency 2. `http_server_builder` initializes its own defaults (event 1024, TLS-accept 2, producer 2, consumer 2); actual concurrency depends on which layer supplies the configuration.

## 3. Behavior Model

### Open and worker initialization

```text
network_server::open(...)
  -> server_socket::open(listener)
  -> create platform multiplexer
  -> allocate network_multiplexer_context_t
  -> configure queues, worker groups and callback context
  -> session_manager.set_server_conf(conf)
  -> addref server_socket
  -> start platform-specific accept work when required
  -> start TLS-accept workers for secure stream sockets
  -> return context handle
```

The listener setup differs by transport: TCP/TLS uses a stream bind/listen path, while UDP/DTLS binds a datagram socket. The Linux DTLS path explicitly constrains producer concurrency to one for the supported epoll handshake flow. Producer/consumer work loops are created through the corresponding `*_loop_run()` methods rather than being synonymous with merely opening the listener.

### Address family and listener contexts

`network_server::open(handle, family, port, server_socket, ...)` forwards `family` to `server_socket::open()`; it does not itself merge IPv4 and IPv6 into one listener. To serve both families, the caller can invoke `open()` twice, using `AF_INET` and `AF_INET6`, and retain the two returned context handles independently.

```text
open(handle_v4, AF_INET, port, ...)
  -> IPv4 socket + multiplexer context

open(handle_v6, AF_INET6, port, ...)
  -> IPv6 socket + multiplexer context

handle_v4: accept/event loop + consumer loop + callback
handle_v6: accept/event loop + consumer loop + callback
```

The two contexts have separate listener and multiplexer state and each needs its own loop start/stop and `close()` call. The source example `test/applet/tcpserver2/run_server.cpp` opens both on the same configured port and registers the same accept callback for both. That demonstrates the caller's two-listener pattern; it does not guarantee that every OS/socket configuration permits both binds to coexist, nor that the IPv6 socket accepts IPv4-mapped connections. Those behaviors depend on the selected socket backend and operating-system dual-stack settings.

Address-family support at this layer should also be distinguished from address-policy support: accepted peer addresses are carried to the callback, but `ipaddr_acl` has its own compile-time IPv6 representation requirement. See [the server overview](README.md#ipv4-and-ipv6-listener-model) and [IP address/ACL model](../basic/ipaddr/README.md).

### Accept and handshake

```text
accept routine
  -> accept socket + peer address
  -> optional accept-control callback
       STOP -> close socket
       CONTINUE -> continue
  -> plain socket -> session_accepted(...)
  -> secure socket -> enqueue accept_context
                    -> TLS-accept worker
                    -> server_socket::tls_accept(...)
                    -> success: session_accepted(...)
                    -> failure: server_socket::tls_accept_fails(...)
```

The separate TLS-accept stage exists because a handshake may take substantially longer than accepting a TCP socket. `accept_queue_lock` protects both the pending queue and the active TLS-accept socket registry. A worker removes one queue item and registers its socket as active in one locked transition. This prevents shutdown from missing a socket between dequeue and handshake entry. `tls_accept_ready()` uses the same lock when checking queue state.

During shutdown, `cleanup_tls_accept()` passes every still-queued socket to `server_socket::tls_accept_fails()` exactly once, making the adapter the single close owner for both queued cancellations and handshake failures. For sockets already in `tls_accept()`, it calls `shutdown()` to interrupt in-flight TLS I/O but does not close the descriptor from the shutdown thread. The worker unregisters the active socket immediately after `tls_accept()` returns, then transfers a successful context to `session_accepted()` or delegates failed-handshake closure to `tls_accept_fails()`. The TLS worker is joined before the server releases its `server_socket` reference or deletes the shared context.

The OpenSSL adapter preserves the raw accepted descriptor when its server handshake fails, frees the partial SSL context without closing that descriptor, and closes it through `tls_accept_fails()` after the worker has left the active registry. This keeps descriptor closure single-owner and prevents shutdown from calling `shutdown()` on a descriptor that an adapter has already closed and the OS may have reused.

The shutdown-admission boundary is coordinated by the context's `admission_lock` and `shutdown_started` state. The listener's numeric descriptor is also retained separately as `listen_socket`, so workers can snapshot/use the descriptor without dereferencing the listener `socket_context_t` after close begins. `close()` sets the state before closing the listener. The accept path checks it before accepting and again after a socket has been accepted; TLS queue insertion is serialized against the same boundary. `session_accepted()` holds the admission lock across manager registration, multiplexer binding, connect notification, and the initial Windows read submission. Thus a Session setup already holding the lock completes before shutdown is declared, while a setup arriving after the boundary closes its accepted socket context instead of registering a Session. Worker-loop start methods also reject new TLS-accept, producer, or consumer workers after the boundary. Linux producer callbacks do not enqueue new stream/datagram work after shutdown; Windows read/datagram completions arriving after the boundary are consumed and their operation references released, but they are not converted into new consumer work or re-armed. Disconnect completions still run the Session retirement path. The admission rule prevents new submissions after shutdown begins. The later managed-Session retirement and IOCP completion-drain steps establish that all submitted receive completions are consumed before producer workers stop; queued consumer work is settled separately.

### Producer path: event to raw stream

```text
multiplexer event/completion
  -> identify event socket
  -> session_manager.find(event socket)
  -> add a temporary session reference
  -> network_session::produce(...)
       -> transport read (or TLS read loop)
       -> network_stream::produce(bytes, optional peer)
       -> priority event_queue.push(session)
  -> release temporary reference
```

The platform backends deliver read data differently: the Linux path reads through the socket wrapper into the session buffer; the Windows completion path can pass the transferred buffer and size. TLS processing may perform repeated SSL reads while data remains available, then schedules the session when data has been produced. The producer stage buffers input; it does not decide application message boundaries.

### Consumer path: raw stream to callback

```text
consumer worker
  -> pop next session from event_queue
  -> network_session::consume(protocol_group, ...)
  -> _stream.read(protocol_group, _request)
  -> network_stream framing loop
  -> protocol_group.is_kind_of(prefix)
  -> protocol.read_stream(...)
  -> complete message(s) in _request
  -> callback with message + session context
```

The priority queue schedules sessions, not individual TCP packets as independent requests. A single consumer pass may yield multiple complete messages; incomplete trailing data remains buffered. Protocol selection and message framing are owned by `network_protocol_group`, `network_protocol`, and `network_stream`, not by the event backend.

`network_server::add_protocol()` retains the registered interpreter through the protocol group. The current `remove_protocol()` path has a caveat: `network_protocol_group::remove()` releases the stored reference but leaves the protocol-id map entry in place. It is therefore not a safe unregister operation in this source state. `clear_protocols()` releases the registered references and clears the map; do not describe `remove_protocol()` as equivalent to erasing an entry.

### Shutdown and ownership

The implemented `network_server::close(context)` first sets `shutdown_started` under the admission lock, then follows this worker/resource sequence:

```text
close listening socket
  -> Windows: signal/wait accept workers
  -> cleanup_tls_accept()
  -> signal/wait TLS-accept workers
  -> take_all_for_retirement()
       -> mark remaining Sessions RETIRING
       -> transfer manager references out of both maps
       -> stream Sessions: unbind + one mux_disconnect callback
       -> shared UDP / peer DTLS Sessions: no connection disconnect callback
       -> retire adapter contexts; borrowed datagram listener descriptors are not force-closed
  -> Windows: wait_for_io_completions()
       -> keep IOCP producer workers alive until all submitted receive completions are consumed
  -> signal/wait producer workers
  -> signal/wait consumer workers
       -> allow an in-flight callback to return
       -> no new consumer callback starts after its stop signal
  -> event_queue.clear()
       -> discard entries still pending at the shutdown boundary
       -> release each queue-owned Session reference once
  -> protocol_group.clear()
  -> release context's server_socket reference
  -> close multiplexer
  -> invalidate context signature
  -> delete context
```

The TLS-accept worker join is the first quiescence barrier: active adapter calls must return and complete their success/failure ownership path before the server socket reference or context is released. After that, `take_all_for_retirement()` atomically marks and transfers every remaining manager-owned Session reference. A stream Session follows the same disconnect notification policy as an ordinary `session_closed()`: its multiplexer registration is removed and exactly one `mux_disconnect` callback is dispatched. The shared UDP listener Session and peer-keyed DTLS Sessions do not represent independently accepted stream connections, so shutdown retires their adapter contexts without synthesizing per-peer `mux_disconnect` events.

The shared datagram Session's adapter context wraps the listener descriptor without owning that native descriptor. The listener is closed by the server context; retirement invalidates the wrapper descriptor atomically with the RETIRING transition, before a concurrent completion can destroy the adapter context; it releases adapter state and does not force-close the borrowed descriptor again. Invalidating the wrapper also prevents an OpenSSL DTLS destructor from calling `SSL_shutdown()` through a stale or reused descriptor. Stream Sessions, in contrast, own accepted descriptors and close them to cancel pending IOCP receives. An outstanding operation reference keeps its Session and adapter context alive until its completion is consumed.

A manager lookup returns a referenced Session, so work already holding a reference can outlive removal from the lookup map. Manager-reference transfer, transport-context retirement, operation completion, queue-reference settlement, and final object destruction are distinct lifetime stages. On Windows, the server context counts each overlapped receive before submission and rolls the count back if submission fails synchronously. Each delivered completion first runs `complete_io_operation()`, which releases the Session operation reference and closes a retired adapter context when its final operation completes; the server then decrements the context-wide count. After all manager-owned Sessions have entered retirement, `network_server::close()` waits on the counting completion signal until that count reaches zero. Producer workers remain in the IOCP dispatch loop throughout this wait, including for Sessions that were removed from the manager before shutdown began. Only then are producer workers signaled and joined, before the completion port is closed. Linux epoll has no overlapped receive completions and skips this IOCP-specific barrier.

Consumer shutdown uses an explicit **finish-in-flight, discard-pending** policy. Producer workers are stopped first, so no new queue entries can be posted. The consumer stop signal is then delivered and every consumer worker is joined; a callback already executing is allowed to return, while entries that have not been popped are not dispatched after the stop signal. Once all consumers have returned, `event_queue.clear()` releases every remaining queue-owned Session reference exactly once. The queue is cleared before `protocol_group.clear()`, so protocol registrations remain available until no consumer worker can use them. The MLFQ queue-size snapshot is synchronized with concurrent post/pop operations.

### Real-code example: listener setup and event loops

`test/applet/tcpserver2/run_server.cpp` shows the caller-side lifecycle: construct `network_server` and a `naive_tcp_server_socket`, call `open()` for IPv4/IPv6, register `accept_handler`, then start consumer and event loops. The callback handles connect/read/disconnect events and echoes read bytes.

```text
configure server_conf + socket
  -> network_server.open(...)
  -> set_accept_control_handler(...)
  -> consumer_loop_run(...) + event_loop_run(...)
  -> consumer_routine(event, session, bytes)
```

Compare this with `test/applet/tlsserver/run_server.cpp` to see the same orchestration around a secure socket. The applet owns configuration and application behavior; `network_server` owns the listener/event/session machinery.

## 4. Relationships
- `network_server.hpp/.cpp` — context fields and worker routines.
- [Server overview](README.md) — integrated socket-to-application flow.
- [Network session](network_session.md) — session state and lifetime.
- [Network stream and protocol](network-stream-and-protocol.md) — framing path.
- [Socket model](../basic/socket-model.md) — common socket contract.
- [HTTP server](../http/README.md) — higher-level protocol/callback layer.

## 5. References
No external references are currently listed.
