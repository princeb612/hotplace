## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1157                    │
│ Source base : Revision 1157                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# Network server execution model

## 1. Role

`network_server` coordinates listeners, platform event delivery, Sessions, and application callbacks. The Multiplexer reports socket readiness or I/O completion; the server schedules the corresponding Session work.

## 2. Main components

| Component | Responsibility |
|---|---|
| `network_multiplexer_context_t` | Shared listener, callback, worker, Session manager, and Protocol registry context |
| Accept path | Accepts TCP connections and applies the optional accept-control callback |
| TLS-accept workers | Complete the secure adapter handshake before Session registration |
| Producer workers | Read or receive transport bytes and queue them on the Session |
| Consumer workers | Move bytes through the adapter, frame protocol messages, and invoke callbacks |
| `network_session_manager` | Registers Sessions and provides referenced lookups |
| `network_protocol_group` | Holds shared Protocol definitions for classification |

The implemented server backends use epoll on Linux and IOCP on Windows.

## 3. Accept and Session registration

```text
listener / accept event
        │
        ▼
accept socket + peer address
        │
        ▼
accept-control callback
   ┌────┴─────┐
  STOP     CONTINUE
   │           │
 close         ▼
          Plain socket?
          ┌────┴─────┐
         yes         no
          │           │
          ▼           ▼
    register       accept queue
    Session            │
                       ▼
                TLS-accept worker
                       │
                 adapter handshake
                       │
                       ▼
                register Session
```

The secure accept stage is separate because a TLS handshake can outlast the socket-accept operation. A successful Plain or secure connection is registered with the Session manager and bound to the Multiplexer before normal producer/consumer processing.

## 4. Producer and consumer path

```text
Multiplexer readiness / IOCP completion
                  │
                  ▼
       Session manager lookup
                  │
                  ▼
       network_session::produce()
                  │
                  ▼
          network_wire_stream
                  │
                  ▼
       consumer worker / consume()
                  │
                  ▼
             TLS Adapter
                  │
                  ▼
            network_stream
                  │
                  ▼
       shared Protocol classification
                  │
                  ▼
            protocol_stream
                  │
                  ▼
          application callback
```

The Session owns the wire, cleartext, and completed-message queues. The adapter converts between wire bytes and cleartext. The shared Protocol registry identifies the parser; each parse call uses the accumulated cleartext input and returns progress plus the exact consumed message length.

For stream connections, the consumer delivers one completed message at a time. This preserves callback and interim-response ordering when the input contains pipelined messages. Incomplete input remains queued for a later pass. Plain UDP routes datagrams into peer-specific queues so one peer's parser input does not mix with another's.

## 5. Listener address families

`network_server::open()` creates a listener for the supplied address family. Applications that need separate IPv4 and IPv6 listeners can open two contexts:

```text
open(AF_INET,  port) ──> IPv4 listener + context
open(AF_INET6, port) ──> IPv6 listener + context
```

Each context has its own listener and event lifecycle. Whether both listeners can bind the same port, and whether an IPv6 socket accepts IPv4-mapped connections, depends on the operating system and socket configuration.

## 6. Shutdown and ownership

Shutdown first closes server and Session operation admission. After the listener and Accept Worker are quiescent, the manager transfers its references into a Context-owned retirement batch and Sessions enter retirement before TLS-Accept Workers are joined. The batch remains the independent owner across close retries.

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
transfer manager refs to persistent retirement batch
              |
              v
begin Session retirement
              |
              v
TLS-accept cleanup pass 1 / join workers / cleanup pass 2
              |
              v
request Multiplexer shutdown admission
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
clear Protocol registrations
              |
              v
close Multiplexer + release context
```

A Session reference protects object lifetime, while retirement prevents new transport work. Existing callback and I/O references are released independently. On Windows, producer workers remain available until submitted IOCP completions are consumed; on Linux, the shutdown path also waits for outstanding Session operation/context pins before releasing the retirement references.

Worker creation does not guarantee that its thread has already entered the backend Event Loop. On Windows, a Producer created before shutdown may therefore start late. IOCP shutdown rejects new operation leases and bindings, while allowing Event Loop entry only for draining already-outstanding operation leases. That drain-only entry closes when the final lease is released. The Server checks that a live Producer exists before waiting for pending IOCP completions; if none remains, close returns an error without releasing the incomplete shutdown context.

Consumer shutdown allows a callback already in progress to return, but does not start callbacks for entries still pending after the stop boundary. Those queue entries are discarded and their Session references released before Protocol registrations are cleared.

## 7. Protocol registration

`network_server::add_protocol()` registers a shared Protocol definition in the context's `network_protocol_group`. The group retains a reference while the entry is registered. `remove_protocol()` removes the matching object from the registry and releases that registration reference after unlocking; `clear_protocols()` detaches all entries and releases their references.

Protocol objects are shared definitions and stateless parsers. Connection-specific input and progress remain in the Session's queues, not in a Protocol binding stored on the Session.

## 8. Related material

- [Network server overview](README.md) — public API and integrated server flow.
- [Network session](network_session.md) — Session queues, identity and lifetime.
- [Network stream and protocol](network-stream-and-protocol.md) — adapter and framing boundaries.
- [Socket model](../basic/socket-model.md) — socket and adapter contract.
- [HTTP server](../http/README.md) — application protocol and callback layer.
