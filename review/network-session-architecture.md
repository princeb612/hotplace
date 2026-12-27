# Hotplace Network Session Architecture

## Source Baseline

- Source revision: 1158
- Source base : Revision 1158
- Coverage: incremental recheck of Protocol registry removal and Network Server shutdown/Session retirement; earlier explicitly versioned QUIC observations remain historical.
- Review question: how does the session boundary separate network lifecycle from protocol-specific wire construction and reconstruction?

## 1. Perspective

It is difficult to see the overall structure of hotplace's network layer if it is viewed simply as a collection of `socket` wrappers.

The more useful view is the progression from a socket to `network_session`, which represents a communication unit, followed by a separation between streams and protocols.

Conceptually:

```text
socket
   ↓
network_session
   ↓
network_stream
   ↓
network_protocol
```

When multiple sessions have to be managed simultaneously, a multiplexer and accept/producer/consumer roles are added around this structure.

```text
                    multiplexer
                         │
              ┌──────────┼──────────┐
              ▼          ▼          ▼
           session     session     session
              │          │          │
            stream     stream     stream
              │          │          │
           protocol   protocol   protocol
```

This document reviews that hierarchy from the perspective of hotplace's network architecture.

---

## 2. The Socket Is Only the Starting Point

A socket is the actual communication endpoint provided by the operating system.

POSIX systems use socket/file-descriptor APIs, while Windows uses the Winsock family of APIs.

From the application protocol's perspective, however, an fd alone is not enough.

```text
fd / socket
    ↓
connection state
    ↓
read / write state
    ↓
protocol context
    ↓
session
```

The first purpose of a network abstraction is therefore to establish a boundary between OS-specific socket APIs and higher-level network logic.

In hotplace, the socket and multiplexer layers under `sdk/io/system` and the network abstractions under `sdk/net` share this responsibility.

---

## 3. `network_session`

`network_session` can be viewed as the central abstraction for handling one connection or communication unit at a higher level. The current implementation uses it for TCP/TLS connection sessions, a shared UDP listener-socket session, and per-peer DTLS sessions; it is not restricted to one accepted TCP connection.

Conceptually:

```text
network_session
    ├── connection state
    ├── endpoint / socket relationship
    ├── stream handling
    └── protocol relationship
```

The important point is that a session is not simply another name for a socket.

A socket is an OS resource; a session is closer to an abstraction representing the lifecycle and state of a network communication.

```text
OS resource
    ↓
socket
    ↓
network_session
    ↓
application/network logic
```

This boundary allows higher-level code to avoid depending directly on socket-descriptor details.

---

## 4. `network_stream`

A stream concept appears above the session.

```text
session
   ↓
stream
```

A `network_stream` is implemented as a per-session queue of `network_stream_data` chunks, rather than as a protocol's logical stream identifier. Each chunk owns a copy of its bytes and can retain the peer address for datagram input.

For connection-oriented protocols, the following model is natural:

```text
connection
    ↓
one or more data flows
```

`network_session` maintains two `network_stream` instances: `_stream` receives raw data chunks, while `_request` holds data after protocol interpretation. `network_session::consume()` reads from `_stream` through `_request.read(protocol_group, &_stream)` and then returns the completed request buffers. `network_stream::write()` uses `network_protocol_group` to identify a protocol and call its `read_stream()` method; it can retain incomplete input, emit complete messages, or discard input classified as forged, crash, or too large.

```text
network_session
       │
       ├── state / lifecycle
       │
       ▼
network_stream
       │
       ├── read
       ├── write
       └── data flow
```

This separation lets protocol implementations focus on the data flow they process rather than on which socket happens to carry it.

---

## 5. `network_protocol`

The protocol layer adds the semantic meaning of the communication.

```text
network_session
       ↓
network_stream
       ↓
network_protocol
```

At this layer, concepts such as the following are interpreted:

- message
- frame
- packet
- handshake
- application data

The registry-removal defect observed in the Revision 1149 review is corrected in Revision 1155. `network_protocol_group::remove()` now verifies both the protocol ID and pointer identity while holding its lock, erases the map entry, then releases the registry reference after unlocking. `network_server::remove_protocol()` delegates to this operation. The older warning is historical and is not a current Revision 1155 finding.

The responsibilities can therefore be summarized as:

```text
socket
  └─ OS communication endpoint

session
  └─ connection/lifecycle abstraction

stream
  └─ data flow abstraction

protocol
  └─ wire/application semantics
```

This separation is especially useful when different protocols such as TLS, HTTP/2, and QUIC are implemented on top of a common network foundation.

---

## 6. The Position of the Multiplexer

Handling multiple connections requires more than processing each socket independently in a blocking manner.

The hotplace system layer provides platform-specific I/O multiplexing abstractions.

```text
POSIX
 ├─ epoll
 └─ ...

Windows
 └─ IOCP
```

At a higher level:

```text
                multiplexer
                     │
       ┌─────────────┼─────────────┐
       ▼             ▼             ▼
    socket A      socket B      socket C
       │             │             │
    session A     session B     session C
```

The multiplexer does not own the protocol semantics of a session.

Its role is closer to efficiently reporting:

> Which endpoint has an I/O event?

---

## 7. Accept and Session Creation

On the server side, an incoming connection produces a new communication endpoint from the existing listening socket.

Conceptually:

```text
listening socket
       ↓
     accept
       ↓
new socket
       ↓
network_session
       ↓
network_stream / protocol
```

The accept layer can therefore be viewed as the boundary that discovers a new connection and attaches it to the session lifecycle.

This allows server logic to focus on how a new session should be initialized rather than on the operating system's accept call itself.

---

## 8. Producer / Consumer Perspective

As the network architecture grows, it can become useful to separate I/O events from actual data processing.

Conceptually:

```text
I/O / event source
        ↓
     producer
        ↓
       queue
        ↓
     consumer
        ↓
 protocol/session processing
```

A producer creates and forwards data or events, while a consumer connects them to actual processing.

This does not mean that every network path must use exactly the same producer/consumer structure.

The current server implementation makes this separation concrete: `network_server` runs a multiplexer event loop through producer threads, queues ready `network_session` objects in a priority-aware `t_mlfq<network_session>`, and uses consumer threads to call `network_session::consume()` before dispatching completed buffers to the application callback. TLS acceptance has a separate worker/queue path where required. This is a concrete implementation path, not a requirement that every transport use identical scheduling.

The important architectural direction is that **I/O readiness can be separated from protocol processing**.

---

## 8.1 Revision 1155 lifecycle recheck (historical baseline)

The current shutdown implementation has two important lifetime boundaries beyond the conceptual producer/consumer model:

- **Linux epoll registration retirement:** after Session operation admission closes, `network_server::close()` snapshots active stream Sessions and unbinds their epoll registrations before listener and Worker teardown. This prevents repeated level-triggered HUP dispatch while coordinated shutdown is emptying the manager. The later retirement callback path does not unbind those Linux stream Sessions a second time.
- **Context-owned retirement and retry:** after Listener and Accept/TLS-Accept work quiesce, the manager transfers its Session references into a persistent Retirement Container. Shutdown keeps those references while callbacks, Adapter contexts, IOCP completions, and Producer/Consumer Workers settle. TLS-Accept sockets whose close fails remain in a Context-owned queue; cleanup is repeated after the TLS-Accept Workers join. The Multiplexer close is the final backend gate, and a failed final close retains the Context and Server Socket/Adapter reference for retry.

The corresponding source anchors are `sdk/net/server/network_server.cpp` (`network_server::close()`, `cleanup_tls_accept()`, and `session_closed()`), `network_session_manager.cpp` (`take_all_for_retirement()`), and `network_protocol_group.cpp` (`remove()`). The lifecycle regression groups are split under `test/testcase/net/gpt/session/`; TLS-Accept-specific retry cases are under `test/testcase/tls/gpt/transport/testcase_gpt_loopback_tcp_network_server.cpp`. These are source-presence and source-review statements, not runtime verification claims.

## 8.2 Revision 1157 IOCP late-Producer drain boundary

The Revision 1157 source adds a distinct admission rule for Windows IOCP shutdown. Creating a Producer Worker is asynchronous; the Worker may not have entered `event_loop_run()` when the Server requests Multiplexer shutdown. Closing operation admission must therefore not also prevent that already-created Producer from entering the Event Loop to consume completions for operations submitted earlier.

The IOCP lifecycle lock keeps these conditions separate:

- New native operation leases and new socket bindings are rejected after `request_shutdown()`.
- A late Event Loop may enter while the lifecycle is quiescing and at least one operation lease remains outstanding.
- The late Event Loop does not change the lifecycle back to running.
- Once the final operation lease is released, no further drain-only Event Loop may enter.

The Server-side drain has a corresponding guard. It waits while submitted I/O remains pending and a Producer is active. If pending work remains after all Producers have exited, it returns an error and leaves the Server/Multiplexer context retained for retry rather than treating an undrained queue as a successful close.

The dedicated IOCP regression constructs the relevant ordering directly: hold an operation lease, request shutdown, queue a completion while no Producer is running, then start a Producer and verify that it dispatches the completion. It also verifies that new operation admission remains closed and that Event Loop admission closes again after the final lease is released. This is source/test coverage; execution results are recorded separately in the project's verification records, not inferred from the presence of the test.

Source anchors: `sdk/io/system/windows/multiplexer_iocp.cpp` (`request_shutdown()`, `event_loop_run()`, and operation-lease lifecycle), `sdk/net/server/network_server.cpp` (`wait_for_io_completions()` and `network_server::close()`), and `test/testcase/net/gpt/session/testcase_network_multiplexer_lifecycle.cpp` (`test_multiplexer_iocp_late_loop_entry_during_drain()`).

## 8.3 Revision 1158 Wire-to-Adapter transfer boundary

The Session's input path separates queue ownership from Adapter execution. `network_session::consume()` serializes detached Wire batches with the transfer lock, checks operation admission and acquires an operation reference while holding the Session lock, then lets the Adapter process the detached batch without holding the Session lock. This avoids a lock cycle when TLS control-Send handling waits for an IOCP completion whose settlement also needs the Session lock.

The corresponding output path keeps Send reservation and asynchronous buffer lifetime within the Session's operation accounting. A reservation pins the transport context before Adapter preparation; completion or rollback settles that reservation before the context can retire. The platform-specific details differ, but the ownership rule is shared: queued bytes, Adapter work, and native completion each have an explicit lifetime boundary.

Source anchors: `sdk/net/server/network_session.cpp` (`consume()`, `send_internal()`, and `retire_socket_context()`); `test/testcase/net/gpt/session/testcase_network_session_protocol.cpp` and `testcase_network_session_send.cpp`; TLS Adapter cases in `test/testcase/tls/gpt/transport/testcase_gpt_network_session_adapter.cpp`. These are source-review and testcase-presence statements, not claims that the tests were executed at this revision.

## 9. Overall Structure

Putting the preceding pieces together gives an approximate architecture:

```text
                       application / protocol
                                │
                                ▼
                       network_protocol
                                │
                                ▼
                        network_stream
                                │
                                ▼
                       network_session
                                │
                                ▼
                         socket / endpoint
                                │
                                ▼
                         OS I/O subsystem
                                │
              ┌─────────────────┼─────────────────┐
              ▼                 ▼                 ▼
             epoll             IOCP             ...
              │                 │
              └───────── multiplexer ─────────────┘
                                │
                                ▼
                         event processing
                                │
                         producer/consumer
```

The actual implementation has more detailed relationships than this diagram, but these are the core connections worth retaining when reconstructing the architecture. At Revision 1149, `network_session_manager` actively tracks stream/listener sessions in `_session_map` and DTLS peer sessions in `_dgram_session_map`. The header declares a `quic_session_map_t` type and `get_quic_session()` method, but it has no QUIC map member and the method has no definition in `network_session_manager.cpp`.

---

## 10. Relationship to the Protocol Stack

An interesting aspect of hotplace's network architecture is that multiple protocols can be built above session/stream abstractions.

For example:

```text
socket
   ↓
network_session
   ↓
network_stream
   ↓
TLS / DTLS
   ↓
application protocol
```

QUIC requires a different mapping because the protocol itself strongly defines connection, packet, and stream concepts. In the current source, QUIC has its own `quic_session`, `quic_streams`, and packet publisher; these are not yet integrated into the common `network_server` session-manager path.

```text
QUIC connection
   ├── packet
   ├── frame
   └── stream
```

Therefore, `network_stream` should not be treated as a one-to-one mapping to every protocol's wire-level stream. It is better understood as hotplace's internal abstraction for a data flow.

---

## 11. Session and Protocol Should Remain Separate

If protocol implementation directly manages the socket lifecycle, unrelated responsibilities can quickly become mixed together:

```text
socket open
connect
read
write
TLS handshake
HTTP parsing
timeout
close
```

With separate abstractions, the responsibilities become clearer:

```text
session
 └─ connection lifecycle

stream
 └─ data transfer

protocol
 └─ protocol semantics
```

This separation fits hotplace's development style, where protocol study is repeatedly extended into working implementations.

---

## 12. Session Boundary and Wire Construction

The session abstraction is not only a place to keep connection lifecycle state. It also provides a useful boundary at which protocol-specific material can be turned into, or reconstructed from, wire-oriented units.

The DTLS and QUIC implementations make this relationship visible.

```text
higher-level protocol state
          │
          ▼
   session-level boundary
          │
      ┌───┴────┐
      ▼        ▼
 construction  reconstruction
      │        │
  publisher   arrange
      │        │
      ▼        ▼
 wire output  usable records
```

For DTLS, the send and receive directions are deliberately different problems. `dtls_record_publisher` turns handshake/record material into DTLS records, while `dtls_record_arrange` deals with ordering and reconstruction concerns that arise when records arrive through a datagram transport.

```text
DTLS send
TLS / handshake record
        ↓
dtls_record_publisher
        ↓
DTLS records / datagrams

DTLS receive
datagram input
        ↓
dtls_record_arrange
        ↓
ordered / usable records
        ↓
TLS processing
```

QUIC makes the same boundary visible in a different form. `quic_packet_publisher` materializes protocol material into a QUIC packet, where TLS handshake data becomes CRYPTO-frame material rather than a TLS record, while application data and transport control are represented by other QUIC frames.

```text
TLS handshake / application / transport state
                    │
                    ▼
          quic_packet_publisher
                    │
       ┌────────────┼────────────┐
       ▼            ▼            ▼
    CRYPTO       STREAM        ACK / PADDING
       │            │            │
       └────────────┼────────────┘
                    ▼
               QUIC packet
```

The architectural point is not that DTLS and QUIC share one publisher class. It is that the protocol boundary provides a place where semantic protocol state is materialized into wire units without making the lower network foundation responsible for protocol-specific layout. This wire-construction path must not be mistaken for completed QUIC session integration: `network_session_manager::get_quic_session()` is declared but has no implementation in Revision 1149, and `network_server` currently routes datagram events through the generic datagram-session path. The HTTP server builder can select `service_http3` and open a QUIC listener, but `http_server::consume()` currently dispatches HTTP/1.1 and HTTP/2 only; it does not parse or dispatch HTTP/3 requests. Thus QUIC listener startup is not completed HTTP/3 server integration. This publisher boundary exists independently of whether the common `network_server` has a complete transport-specific session path for that protocol.

---

## 13. Platform Abstraction and Its Relationship to the Network Layer

Hotplace targets both older Linux environments and Windows, so upper-level code needs to avoid directly depending on platform-specific network APIs as much as practical.

The resulting boundary can be summarized as:

```text
platform-specific API
        ↓
sdk/io/system
        ↓
socket / multiplexer abstraction
        ↓
sdk/net
        ↓
session / stream / protocol
```

This is more than a portability wrapper. It is also a boundary that separates responsibilities within the network subsystem.

---

## 14. Practical Meaning of the Structure

The architecture can be summarized very simply:

```text
"An I/O event occurred"
        ↓
multiplexer / event layer

"Which connection is this?"
        ↓
network_session

"Which data flow is involved?"
        ↓
network_stream

"What do these bytes mean?"
        ↓
network_protocol
```

Moving upward means moving from OS resources toward protocol semantics.

---

## 15. Connections to Other Network Subsystems

This structure connects directly to the TLS/DTLS/QUIC review material.

```text
Network foundation
       │
       ├── socket
       ├── multiplexer
       ├── session
       └── stream
              │
              ▼
          TLS / DTLS
              │
              ▼
             QUIC
              │
              ▼
       HTTP / application
```

The layering relationship between TLS and QUIC is not literally a simple serial stack, so this diagram should only be read as a memory aid for the fact that protocol implementations build on the network foundation.

---

## 16. Related Code

### I/O Foundation

- `sdk/io/system/socket`
- `sdk/io/system/multiplexer`
- `sdk/io/system/multiplexer.hpp` — common multiplexer contract and event identifiers
- platform-specific multiplexer implementations selected by the I/O system layer

### Network Abstraction

- `sdk/net/server/network_session.hpp/.cpp` — session and session-manager implementation
- `sdk/net/server/network_stream.hpp/.cpp` — queued byte data and protocol-aware framing
- `sdk/net/server/network_protocol.hpp/.cpp` and `network_protocol_group.cpp` — protocol recognition/dispatch
- `sdk/net/server/network_server.hpp/.cpp` — accept, producer, consumer, and multiplexer orchestration

### Higher-Level Protocols

- TLS / DTLS
- HTTP/HTTP2
- HTTP/3 frame/QPACK source (server request consumption remains incomplete)
- QUIC

When reading the source after this document, it is often easier to start from `network_session` and move downward or upward rather than beginning at the socket layer.

---

## 17. Current Status

The most important architectural boundary in the current structure is:

```text
OS / platform
      ↓
I/O abstraction
      ↓
socket / multiplexer
      ↓
network session
      ↓
network stream
      ↓
protocol semantics
```

Server-side accept handling and event producer/consumer roles connect the session lifecycle to I/O processing. At Revision 1149, the common `network_server` path covers TCP/UDP and the TLS/DTLS session model. The UDP event path obtains generic datagram sessions through `get_dgram_session()`; `network_session_manager::get_quic_session()` is declared but has no implementation and is not used by `network_server`. QUIC packet/session machinery exists separately, but full QUIC-specific session integration is not complete.

The HTTP/3 boundary is similarly split: `http_server_builder` can start an H3/QUIC listener, but `http_server::consume()` still dispatches HTTP/1.1 and HTTP/2 only. Listener configuration should not be confused with an end-to-end HTTP/3 server path.

Rather than treating this as one large network framework, it is more accurate to view it as the result of **separating network responsibilities while implementing multiple protocols directly in hotplace, with transport-specific integration boundaries at different completion levels**.

---

## 18. In One Sentence

Hotplace's network architecture can be summarized as:

> **A structure that separates socket-level code from protocol interpretation through session → stream → protocol layers, while connecting I/O for multiple connections through multiplexing and event processing.**
