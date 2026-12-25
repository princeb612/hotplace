## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1156                    │
│ Source base : Revision 1156                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# Network session

## 1. Role

`network_session` represents one accepted stream connection or the listener-level datagram session. It owns the stream queues and socket-facing state used between Network Server events and application callbacks.

It does not own a selected Protocol instance. Protocol definitions are registered in the server's shared `network_protocol_group` and classify accumulated input independently of individual Sessions.

## 2. Session data model

```text
network_session
  ├─ socket context / peer / priority
  ├─ network_wire_stream       raw transport bytes
  ├─ network_stream            cleartext input + ordered cleartext output
  ├─ protocol_stream           complete logical protocol units
  ├─ application session data
  ├─ HTTP/2 compatibility state
  └─ reference-counted lifetime
```

The three queues mark distinct boundaries:

- `network_wire_stream` holds bytes at the socket side of the Plain/TLS adapter.
- `network_stream` holds cleartext received from the adapter and ordered cleartext waiting to be sent through it.
- `protocol_stream` holds complete input messages on its Read Queue and typed protocol output units on its Send Queue.

The Protocol registry and parser are shared by the server. The Session supplies the accumulated input and owns the queues; it does not bind a Protocol or retain parser progress on its behalf.

## 3. Stream processing

### Receive path

```text
Multiplexer event / IOCP completion
              │
              ▼
      network_session::produce()
              │
              ▼
      network_wire_stream
              │
              ▼
        Plain / TLS Adapter
              │
              ▼
       network_stream Read Queue
              │
              ▼
      network_session::consume()
              │
              ▼
 network_protocol_dispatcher
              │
              ▼
       protocol_stream
              │
              ▼
       consumer callback
```

Transport reads may split one message or contain several messages. The protocol dispatcher classifies the accumulated cleartext input, invokes the shared stateless parser, and publishes only the exact completed-message prefix. Incomplete bytes remain queued for a later pass; trailing bytes remain available for the next message.

### Send path

```text
application callback
        │
        ▼
network_session::send()
        │
        ▼
network_stream Send Queue
        │
        ▼
Plain / TLS Adapter
        │
        ▼
network_wire_stream Send Queue
        │
        ▼
socket send / completion
```

The cleartext queue preserves application send order. The adapter converts or forwards the bytes to the wire queue. Partial and asynchronous sends retain the unsent suffix and continue from the confirmed progress; later messages do not overtake the queue head.

## 4. Stream and datagram identity

- **TCP/TLS:** each accepted connection has a Session associated with its event socket and socket context.
- **Plain UDP:** the listening socket has one Session. Received datagrams retain their peer address; they do not create a TCP-like connected Session for every sender.
- **DTLS:** peer-specific security state is tracked separately from the listener-level datagram Session.

For Plain UDP, `network_session` keeps a peer-keyed processing state. Each peer generation has its own pending datagrams, cleartext `network_stream`, and completed-message `protocol_stream`:

```text
shared UDP listener Session
          │
          ├── peer A → pending datagrams → stream → protocol units
          ├── peer B → pending datagrams → stream → protocol units
          └── peer C → pending datagrams → stream → protocol units
```

This prevents one sender's partial or malformed input from being combined with another sender's bytes. Peer expiry and capacity limits apply to these peer states, not to the shared listener socket.

## 5. Session lifetime

The manager owns a reference while a Session is registered. Lookups acquire temporary references for producer or consumer work. For a stream Session, retirement closes operation admission and marks the Session as retiring before removing its lookup entry; the manager-owned reference transfers to the close path. DTLS peer retirement removes only the expected peer Session generation before retiring that detached Session. Coordinated server shutdown transfers the manager references into a Context-owned batch that remains alive across close retries.

```text
registered Session
       |
       +-- manager reference
       +-- producer / consumer references
       +-- pending I/O operation pins
       |
       v
close admission / detach the exact lookup entry
       |
       v
close path owns manager reference / Session retires
       |
       v
callbacks and I/O completions settle
       |
       v
retire socket context after operation pins drain
       |
       v
final reference release -> Session destruction
```

A valid object reference protects object lifetime; it does not authorize new socket operations after retirement. On Windows, a pending IOCP receive keeps the Session and its operation context alive until the completion is consumed. On Linux epoll, readiness callbacks and registration retirement provide the event lifetime boundary; synchronous Send operations also hold Session/context pins that the close path drains before releasing its retirement reference.

## 6. Application boundary

The consumer callback receives completed protocol units together with the Session context. Application code sends through `network_session::send()` rather than managing a separate native socket write path.

```text
completed protocol unit + Session
               │
               ▼
         application callback
               │
       ┌───────┴────────┐
       ▼                ▼
   raw response     HTTP response
   session.send()   response.respond(session)
```

The Session provides transport and queue ownership. HTTP request semantics and response construction remain in the HTTP layer.

## 7. Related material

- [Network server overview](README.md) — listener, worker and event lifecycle.
- [Network server execution model](network-server-model.md) — producer/consumer orchestration.
- [Network stream and protocol](network-stream-and-protocol.md) — queue boundaries and stateless protocol framing.
- [Socket model](../basic/socket-model.md) — transport adapter contract.
- `test/testcase/net/gpt/session/testcase_network_session_lifetime.cpp` — Session references and retirement.
- `test/testcase/net/gpt/session/testcase_network_session_protocol.cpp` — protocol classification and message framing.
- `test/testcase/net/gpt/session/testcase_network_session_send.cpp` — ordered send behavior.
