## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1164                    │
│ Source base : Revision 1164                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# Network server

## 1. Role

`sdk/net/server` connects the socket layer to application protocol handlers. It coordinates event delivery, accepted connections, Sessions, transport adapters, protocol framing, and callbacks. It does not implement HTTP semantics or TLS record cryptography.

## 2. Server composition

```text
network_server
  ├─ platform Multiplexer
  ├─ accept / TLS-accept workers
  ├─ producer / consumer workers
  ├─ network_session_manager
  │    └─ network_session
  │         ├─ network_wire_stream
  │         ├─ network_stream
  │         └─ protocol_stream
  └─ network_protocol_group
       └─ shared network_protocol definitions
```

The Multiplexer reports readiness or I/O completion. The Session manager provides referenced Session lookups. The Protocol group retains shared Protocol definitions used to classify accumulated input.

## 3. Data path

```text
socket / Network Server
        │
        ▼
network_wire_stream       raw transport bytes
        │
        ▼
TLS Adapter                Plain / OpenSSL / Trial
        │                   wire ↔ cleartext
        ▼
network_stream             cleartext input / output
        │
        ▼
network_protocol           shared, stateless parser
        │
        ▼
protocol_stream            completed logical messages
        │
        ▼
application callback
```

The three queues belong to the Session and represent different boundaries. A socket read is not assumed to be one application message. The Protocol parser receives accumulated cleartext and reports the exact prefix consumed for each completed message. The `protocol_stream` Send Queue can also hold typed protocol output; `network_protocol_dispatcher::write()` transfers it into the cleartext `network_stream` Send Queue.

See [Network stream and protocol](network-stream-and-protocol.md) for queue and framing behavior.

## 4. Server context

`network_multiplexer_context_t` coordinates the listener and the worker groups:

```text
network_multiplexer_context_t
  ├─ listener + server_socket adapter
  ├─ Multiplexer context + callback
  ├─ accept queue
  ├─ TLS-accept / producer / consumer workers
  ├─ priority event_queue<network_session>
  ├─ network_session_manager
  ├─ persistent retirement batch / operation admission
  └─ network_protocol_group
```

The implemented event backends are epoll on Linux and IOCP on Windows. Secure stream acceptance has a separate TLS-accept stage; successful adapter handshakes are then registered as Sessions.

## 5. Session and message data

`network_session` owns the raw wire, cleartext, and completed-message queues. It does not retain a selected Protocol or a per-connection Protocol parser object. The registered Protocol definitions are shared and stateless; parser progress is derived from the input supplied by the Session.

```text
network_session
  ├─ socket context / peer / priority
  ├─ network_wire_stream
  ├─ network_stream
  ├─ protocol_stream
  ├─ application session data
  └─ reference-counted lifetime
```

Plain UDP uses a shared listener Session and peer-isolated processing queues. DTLS adds peer-specific security Sessions. See [Network Session](network_session.md) for ownership and lifetime.

## 6. Worker flow

### Accept

```text
listener
   │
   ▼
accept + accept-control callback
   │
   ├─ rejected → close socket
   │
   └─ accepted
         │
         ├─ Plain → register Session
         │
         └─ TLS → TLS-accept worker → adapter handshake
                                      │
                                      ▼
                                register Session
```

### Receive and dispatch

```text
Multiplexer event / completion
              │
              ▼
       producer: read bytes
              │
              ▼
       Session wire queue
              │
              ▼
       consumer: Session::consume
              │
              ▼
       Adapter → cleartext queue
              │
              ▼
       Protocol classification / framing
              │
              ▼
       completed message → callback
```

### Send

```text
application callback
        │
        ├─ network_session::send() ───────────────┐
        │                                         │
        └─ protocol_stream Send Queue              │
                   │                              │
                   ▼                              │
        network_protocol_dispatcher::write()       │
                   │                              │
                   └──────────────────────────────┘
                                                  │
                                                  ▼
                                         cleartext Send Queue
        │
        ▼
Adapter → wire Send Queue
        │
        ▼
socket send / completion
```

The queues preserve order across partial and asynchronous progress. The adapter handles TLS record production where applicable; the Network layer does not construct application protocol messages.

The Session serializes Wire-batch detachment and keeps an operation reference while the Adapter transfers the batch, but releases the Session lock before Adapter processing. This prevents a TLS control-Send callback that waits for an IOCP completion from blocking the completion path on the same Session lock. The reference keeps the socket context alive until the transfer settles.

For asynchronous stream Send, the Session reserves its operation lifetime before Adapter preparation can continue outside the lock. Submission or rollback settles that reservation; socket-context retirement waits for outstanding operation pins. Queue acceptance is therefore distinct from native Send completion.

## 7. Shutdown

```text
close server + Session operation admission
          |
          v
Linux: snapshot / unbind stream registrations
          |
          v
close listener / quiesce Accept work
          |
          v
transfer manager refs to retirement batch
          |
          v
begin Session retirement
          |
          v
TLS-accept cleanup -> join workers -> cleanup retry
          |
          v
close Multiplexer operation admission
          |
          v
disconnect callbacks / retire socket contexts
          |
          v
drain submitted I/O completions (IOCP)
          |
          v
stop Producer / Consumer workers
          |
          v
Linux: drain Session / Context operation pins
          |
          v
release retirement refs / clear event queue
          |
          v
clear Protocol registry
          |
          v
close Multiplexer and release context
```

A Session may remain alive while callback, queue, or I/O references are outstanding. Shutdown transfers manager references into a Context-owned retirement batch and begins retirement before waiting for TLS-accept workers; disconnect callbacks and socket-context retirement occur only after the accept boundary is quiescent. The batch remains the independent owner across close retries. Windows IOCP completion draining and Linux epoll operation-pin draining follow their respective backend lifetimes. Windows IOCP has a specific late-Producer drain rule. Worker creation is asynchronous, so a Producer may be created before shutdown but enter its Multiplexer Event Loop only after `request_shutdown()`. Shutdown closes admission for new operation leases and bindings, but an IOCP Event Loop may still enter while an already-submitted operation lease remains outstanding. This lets that late Producer consume queued completions. Once the final operation lease is released, drain-only Event Loop admission closes. The Server keeps Producers alive while submitted completions remain; if pending completions exist with no active Producer, the close path returns an error and retains the Server/Multiplexer context rather than treating the drain as complete.

## 8. Reopen and restart boundary

A network_multiplexer_context_t belongs to one successful open() call. close() is the terminal operation for that Context: on success it closes the Multiplexer, releases the retained server-socket reference, invalidates the signature, and destroys the Context. The caller must not use the handle after successful close. The next server lifecycle must obtain a fresh Context through a new open() call.

Close can be retryable. If a listener close, Worker drain, TLS-Accept cleanup, outstanding I/O drain, or final Multiplexer close fails, close() returns before destroying the Context. The caller must preserve the same handle and retry close; discarding the handle loses the only caller-side route to finish teardown. Do not start a replacement listener while the previous Context is still live unless the application explicitly supports and safely isolates both contexts.

The socket adapter has a separate per-scheme ownership map. `startup()` registers one socket for the masked scheme and rejects a duplicate; `shutdown()` releases and erases the adapter-owned reference. A live Network Server Context retains its own server-socket reference, so adapter shutdown is not a substitute for Context close.

At Source Basis Revision 1164, the HTTP wrapper has an additional ownership boundary. `http_server::startup_server()` stores a Context handle only after `network_server::open()` succeeds, while `open()` can return an error together with a non-null handle when its rollback close cannot complete. `http_server::shutdown_server()` calls `close()` for each stored handle but does not inspect the individual return values before clearing the handle vector; `http_server::shutdown()` then proceeds with adapter shutdown. Consequently, the wrapper does not preserve a Context handle for retry when either failed-open rollback or failed close leaves the Context alive. Callers of the Network Server API must retain every non-null handle returned by `open()`, including on failure, and retain a handle whenever `close()` returns before successful teardown. The same handle is the retry target; a successful close destroys it.

These statements describe the implementation at the stated source revision. They do not compare reboot states or assert an applet regression cause.

## 9. Related topics

- [Network server execution model](network-server-model.md) — accept, worker and shutdown flow.
- [Network Session](network_session.md) — Session queues, peer identity and lifetime.
- [Network stream and protocol](network-stream-and-protocol.md) — adapter boundary and stateless framing.
- [Socket model](../basic/socket-model.md) — socket and adapter contract.
- [HTTP protocol stack](../http/http-protocol-stack.md) — HTTP protocol implementation above Network framing.
- `test/testcase/net/gpt/` — focused Network and HTTP regression scenarios.
- `test/testcase/tls/gpt/` — TLS adapter and secure transport scenarios.
