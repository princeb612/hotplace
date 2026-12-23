# network_server

```text
┌──────────────────────────────────────┐
│ hotplace study                       │
│ Edition 1 · Revision 1155            │
│ Source base : Revision 1155          │
│ Documented with GPT-6                │
│ — study, reconstruction & review     │
└──────────────────────────────────────┘
```

## Context

`network_server` is the server-side orchestration point where socket I/O, multiplexer events, session ownership, stream/datagram assembly, protocol processing, and application dispatch meet.

The important subject is therefore the **processing model** rather than any individual class.

```text
                    network_server
                           │
             ┌─────────────┼─────────────┐
             │             │             │
        server socket   multiplexer   session manager
             │             │             │
             │        I/O events         │
             │             ↓             │
             │          producer         │
             │             ↓             │
             └────── network_session ────┘
                           │
                 ┌─────────┴─────────┐
                 ↓                   ↓
          network_stream          datagram
                 │                   │
                 ↓                   ↓
              consume             protocol
                 │
                 ↓
          protocol group
                 │
                 ↓
             application
```

This layer is where hotplace's common server machinery becomes reusable across plain TCP/UDP and secure TLS/DTLS paths.

## Why this layer exists

A socket read is too low-level to be the unit of server processing, while an application message is too high-level to be known by the transport layer. `network_server` exists between those two points.

```text
socket / multiplexer
        ↓
     session
        ↓
  accumulated bytes
        ↓
 protocol framing/state
        ↓
 application message
```

The central problem is therefore **where to preserve transport-independent execution state while allowing each protocol to define its own message boundaries**. This explains the session, stream, protocol-group, and dispatch boundaries described below.

## Learning Path

Compare the applets to understand the server abstraction:

```text
tcpserver1 / udpserver1
    └── direct multiplexer-oriented path

tcpserver2 / udpserver2
    └── network_server path

tlsserver / dtlsserver
    └── network_server + server_socket_builder
```

The useful progression is from low-level event handling to shared session
and protocol processing. Follow one incoming connection through accept,
session creation, event scheduling, byte accumulation, and protocol dispatch.

## Conceptual

The network server is organized around a session-oriented processing model. I/O multiplexing determines **when a session should be processed**, the stream layer preserves **what bytes have arrived**, and the protocol layer determines **how those bytes form meaningful units**.

```text
I/O readiness
      ↓
network_session
      ↓
network_stream
      ↓
protocol recognition
      ↓
protocol framing / state
      ↓
application callback
```

The important boundary is therefore not the socket read itself, but the transition from transport bytes to protocol meaning.

```text
transport delivery
      ↓
session scheduling
      ↓
byte accumulation
      ↓
protocol interpretation
      ↓
application meaning
```

### Responsibility Boundaries

| Layer | Responsibility |
|---|---|
| socket / multiplexer | detect transport readiness and deliver I/O events |
| network_session | represent the ongoing connection as a schedulable unit |
| event_queue | schedule session work |
| network_stream | accumulate and preserve received bytes |
| network_protocol_group | recognize which protocol can interpret the bytes |
| network_protocol | establish protocol-specific boundaries and state |
| application callback | consume the interpreted result |

This separation allows transport-specific behavior, stream accumulation, protocol framing, and application dispatch to evolve independently.

### One Read Is Not One Message

A read operation only reports available transport data. It does not imply a protocol boundary.

```text
one read
   ├── partial protocol unit
   ├── exactly one unit
   └── multiple units
```

The stream therefore preserves the input until the protocol layer can determine the appropriate boundary.

### Protocol Interpretation Is Layered

Protocol meaning is recovered progressively rather than in one step:

```text
transport
   ↓
record / packet
   ↓
protocol unit
   ↓
protocol state
   ↓
application message
```

For example, TLS records carry TLS handshake messages, while HTTP/2 frames carry HTTP/2 protocol events. QUIC uses packets and frames while carrying TLS handshake bytes through CRYPTO frames.

The network server's common session/stream machinery stops at the boundary where concrete protocol semantics take over.

## Cross-Topic Boundary

`network_server` provides the execution context in which protocol layers consume transport input; it does not own the semantics of those protocols.

```text
network_server
  │
  ├── TCP stream ──► TLS record ──► HTTP/1.1 or HTTP/2
  │
  ├── UDP datagram ──► DTLS / protocol-specific processing
  │
  └── UDP datagram ──► QUIC packet/frame ──► HTTP/3
```

The important distinction is that the common server layer owns **when and where processing occurs**, while TLS, QUIC, HTTP/2, and HTTP/3 own **what the bytes mean**. The current HTTP/3 server path is especially important to read as a boundary: `http_server_builder` can start a `service_http3` listener using the QUIC socket path and select `h3` ALPN, but `http_server::consume()` currently dispatches HTTP/1.1 and optional HTTP/2 only. The listener/configuration path therefore exists without an end-to-end HTTP/3 request-consumption path.

## Structural

### Orchestration

The current server context combines:

- multiplexer handle and concurrency
- callback configuration
- listening/server socket
- TLS accept synchronization
- producer / accept / TLS / consumer activity
- session manager
- session event queue
- accept control

Concurrent server work is coordinated with mutexes and carried out by threads.

Conceptually:

```text
                         server context
                              │
          ┌───────────────────┼───────────────────┐
          │                   │                   │
      multiplexer         server socket       session manager
          │                   │                   │
          ▼                   ▼                   ▼
       events          accept / read       active sessions
          │                                       │
          └───────────────┬───────────────────────┘
                          ▼
                    worker processing
                          │
                    event queue
                          │
                          ▼
                       consume
```

### Session

`network_session` is the connection-specific state holder between transport activity and protocol processing.

It owns or coordinates:

```text
server_socket
network_stream
request / protocol state
optional higher-level session state
```

For stream transport it can perform TLS/plain reads and push resulting data into the stream/event processing path. For datagrams it handles DTLS/plain datagram processing.

### Session manager

The manager maintains active stream sessions by transport identity and datagram/DTLS sessions using peer/address information.

Session close is a lifecycle operation rather than merely deleting an object:

```text
session close
    ↓
remove from manager
    ↓
unbind from multiplexer
    ↓
application callback
    ↓
release
```

The ordering is part of the architectural concern because the session participates in both the I/O system and the application-visible server state.

### Socket abstraction and construction

The socket layer separates logical scheme selection from concrete provider/implementation:

```text
logical socket scheme
          ↓
server_socket_builder
          ↓
provider / implementation
          ↓
server_socket
          ↓
network_server
```

The common Net layer uses a shared adapter structure. OpenSSL and Trial are sibling `server_socket_adapter` implementations selected by the caller; each adapter maps logical socket schemes to concrete sockets. The current family includes naive TCP/UDP, OpenSSL TLS/DTLS, Trial TLS/DTLS, and Trial QUIC/QUIC2. The OpenSSL adapter does not provide QUIC socket construction. This is a backend choice beneath the common Net server/session orchestration, not a choice between two unrelated Net implementations.

The useful abstraction is therefore not “TLS socket class” but:

```text
transport + security + provider
             ↓
        server_socket
```

### TLS Accept Prosumer Model

TLS acceptance is a distinct producer/consumer boundary before a secure session exists. TCP `accept()` is kept separate from the potentially longer `ssl_accept()` operation.

```text
TCP listen socket
      │
      ▼
 producer / accept
      │
      │ TCP accept()
      ▼
 accept_queue
      │
      ▼
 TLS accept worker(s)
      │
      │ ssl_accept()
      ▼
 network_session
      │
      ▼
 session event queue
      │
      ▼
 normal consumer(s)
```

The two queues have different responsibilities:

| Queue | Boundary | Purpose |
|---|---|---|
| `accept_queue` | accepted socket → secure session | defer TLS handshake work |
| session `event_queue` | session I/O → protocol processing | schedule produce/consume work |

`server_conf` exposes `serverconf_concurrent_tls_accept`. This multiplicity applies to the TLS-accept stage rather than TCP `accept()` itself:

```text
                    accept_queue
                         │
             ┌───────────┼───────────┐
             ▼           ▼           ▼
          worker 1    worker 2    worker N
             │           │           │
             └───────────┼───────────┘
                         ▼
                    tls_accept()
                         │
                         ▼
                  session_accepted()
```

The current source also gives the queue an explicit lifecycle. During shutdown, TLS accept workers are stopped and pending entries are drained/closed rather than being left outside the server lifecycle.

The shutdown path preserves ownership across each asynchronous boundary. On Linux, stream Sessions are first snapshotted and unbound from epoll after operation admission closes, preventing repeated level-triggered HUP delivery against the manager map while callbacks are winding down. The listener is then closed, Accept/TLS-Accept work is stopped, and queued TLS sockets are cleaned up. A failed raw-socket close remains in a Context-owned retry queue; active handshake sockets are interrupted, but the handshake Worker remains their sole raw-socket owner. After TLS-Accept Workers join, a second cleanup pass retries sockets published by those Workers.

Only after Listener and Accept/TLS-Accept quiescence does shutdown close Multiplexer operation admission and transfer Manager references into the persistent Retirement Container. Sessions enter retirement, disconnect callbacks are serialized against active Consumer callbacks, and Adapter contexts are retired. IOCP completions and Producer/Consumer Workers are drained before queue-owned references and Protocol registrations are released. The Multiplexer is the final backend lifetime gate; if its close fails, the Context and Server Socket/Adapter reference remain available for a later close retry.

```mermaid
flowchart TD
    START["Close admission and Session operations"] --> EPOLL["Linux: unbind stream epoll registrations"]
    EPOLL --> LISTENER["Close listener; stop Accept / TLS-Accept"]
    LISTENER --> CLEAN1["Cleanup queued TLS sockets"]
    CLEAN1 --> JOIN["Join TLS-Accept Workers"]
    JOIN --> CLEAN2["Retry sockets published by Workers"]
    CLEAN2 --> MUX["Close Multiplexer operation admission"]
    MUX --> RETIRE["Transfer Manager refs; begin Session retirement"]
    RETIRE --> CALLBACK["Disconnect callbacks / Adapter retirement"]
    CALLBACK --> DRAIN["Drain IOCP completions and Producer / Consumer Workers"]
    DRAIN --> RELEASE["Release queues and Protocol registrations"]
    RELEASE --> CLOSE["Final Multiplexer close"]
    CLOSE -->|failure| KEEP["Retain Context for close retry"]
```


Conceptually, the TCP/TLS path is therefore:

```text
accept TCP client
      │
      ▼
accept control / address policy
      │
      ├── plain TCP ───────────────► session_accepted()
      │
      └── TLS
           │
           ▼
      accept_context → queue
           │
           ▼
      TLS accept worker
           │
           ▼
      server_socket::tls_accept()
           │
           ▼
      session_accepted()
```

This is different from the ordinary session consumer path. The first queue crosses the **socket → secure session** boundary; the second crosses the **session I/O → protocol** boundary.

### Stream boundary is not protocol boundary

A network stream only supplies an ordered byte sequence. The protocol layer decides what those bytes mean and where a complete message ends.

```text
TCP stream
   │
   ▼
network_stream
   │
   ├── queued `network_stream_data` nodes
   ├── `t_chain` handoff when consuming queued nodes
   └── temporary `basic_stream` aggregation for protocol detection/framing
   │
   ▼
protocol detection / framing
   │
   ├── incomplete
   ├── complete
   ├── forged
   ├── crash
   └── too large
   │
   ▼
consume(message_size)
   │
   └── preserve remainder
```

Consequently, a stream read is not necessarily one protocol message. One read may contain a partial message or several complete messages.

### Payload assembly becomes protocol framing

If `network_stream` is viewed only as a payload assembler, it looks like a generic byte-buffer utility. Its more interesting role appears when the surrounding protocol layers are placed on top of it.

Different protocols impose different boundaries on the byte sequence:

```text
                    ordered / packetized input
                              │
             ┌────────────────┼────────────────┐
             │                │                │
             ▼                ▼                ▼
          TCP stream       TLS record       UDP datagram
             │                │                │
             ▼                ▼                ▼
       network_stream    TLS parser       QUIC packet
             │                │                │
             │          ┌─────┴─────┐          │
             │          │           │          │
             │       record      handshake     │
             │          │           │          │
             │          │      extensions      │
             │          │                      │
             ▼          ▼                      ▼
        HTTP/1.x     TLS-protected         QUIC frames
        message      application data          │
             │                                 │
             ▼                                 ▼
        HTTP/2 frame                        HTTP/3 data
```

The important point is that **payload and framing are relative to a layer**.

For example, an HTTP/2 frame is a message boundary at the HTTP/2 layer, but its bytes are carried inside TLS application-data records when HTTP/2 runs over TLS. A TLS handshake message is itself framed inside TLS records, and its extension fields are further structured inside the handshake message.

QUIC is deliberately different: QUIC packets are packetized over UDP, and TLS 1.3 handshake bytes are carried in QUIC `CRYPTO` frames. They are not wrapped in ordinary TLS records inside QUIC.

Thus the same byte-oriented infrastructure participates in several distinct framing models:

```text
HTTP/2 over TCP + TLS

HTTP/2 frame
      │
      ▼
TLS application-data record
      │
      ▼
TCP byte stream
      │
      ▼
network_stream


TLS handshake over TCP

TLS handshake message
      │
      ▼
TLS record
      │
      ▼
TCP byte stream
      │
      ▼
network_stream


HTTP/3 / QUIC

HTTP/3 frame
      │
      ▼
QUIC packet / QUIC frame
      │
      ▼
UDP datagram


TLS handshake over QUIC

TLS handshake message
      │
      ▼
QUIC CRYPTO frame
      │
      ▼
QUIC packet
      │
      ▼
UDP datagram
```

This explains why the server infrastructure should not be documented as merely "reading a payload". It provides the transport/session boundary from which protocol-specific framing can be applied.

### One read does not imply one protocol unit

The same principle appears repeatedly at different layers:

```text
transport input
      │
      ▼
accumulate bytes / packet
      │
      ▼
identify protocol unit
      │
      ├── incomplete ──► wait for more input
      │
      └── complete
             │
             ▼
        consume exactly
        one protocol unit
             │
             ▼
        preserve remainder
```

Examples:

- TCP may split one TLS record across multiple reads.
- One TCP read may contain several TLS records.
- A TLS record may contain handshake bytes that must be accumulated until a complete handshake message is available.
- One HTTP/2 frame may arrive together with the next frame.
- A QUIC UDP datagram may contain multiple QUIC frames, while a QUIC frame may carry only part of a higher-level stream message.

The boundary therefore moves upward as each protocol interprets the bytes produced by the layer below.

### Layered framing model

A useful way to read the current network stack is:

```text
application message
       │
       ▼
protocol framing
       │
       ├── HTTP/1.x message
       ├── HTTP/2 frame
       └── HTTP/3 frame
       │
       ▼
security / transport framing
       │
       ├── TLS record
       └── QUIC packet / frame
       │
       ▼
transport delivery
       │
       ├── TCP byte stream
       └── UDP datagram
```

TLS handshake extensions fit inside this hierarchy rather than beside it:

```text
TLS record
   │
   ▼
TLS handshake message
   │
   ▼
extension vector
   │
   ├── extension type
   └── extension-specific payload
```

For QUIC, the lower relationship changes:

```text
QUIC packet
   │
   ▼
CRYPTO frame
   │
   ▼
TLS handshake bytes
   │
   ▼
TLS handshake message
   │
   ▼
TLS extension
```

The protocol stack is therefore better understood as **successive interpretation of boundaries**, not as one universal stream parser.


### I/O Multiplexing to Protocol Processing: One Session Abstraction

The common processing unit across the I/O and protocol layers is `network_session`, rather than an individual socket read or protocol message.

```text
OS / transport
      ↓
socket + multiplexer
      ↓
network_session
      ├── accept path → TLS accept
      └── event path  → event_queue
      ↓
network_stream
      ↓
network_protocol_group
      ↓
network_protocol
      ↓
application callback
```

The accept queue and the session event queue therefore represent different lifecycle boundaries:

```text
accepted socket
      ↓
accept_queue
      ↓
TLS accept / session establishment
      ↓
network_session
      ↓
event_queue
      ↓
protocol processing
```

#### Raw Stream and Composed Request

`network_session` keeps two `network_stream` objects with different roles:

```text
network_session
 ├── _stream   raw received stream
 └── _request  composed/processed request stream
```

`produce()` places newly received data into `_stream`. `consume()` reads `_stream` through the protocol-aware stream path and produces the data that reaches the callback.

```text
socket read
    ↓
_stream
    ↓
network_stream::read(protocol_group, ...)
    ↓
_request
    ↓
callback
```

This separates **arrival** from **protocol consumption**. A transport read is therefore not assumed to be an application message.

#### Event Queue Schedules Sessions

`network_server` owns an `event_queue` based on `t_mlfq<network_session>`. `network_session::produce()` schedules the session when new stream data is available, using the session priority.

```text
new input
   ↓
session->produce(...)
   ↓
stream receives data
   ↓
event_queue.push(session)
   ↓
consumer
   ↓
session->consume(...)
```

The queue is consequently a **work scheduler**, while `network_stream` remains the **data accumulator**.

#### From Transport Input to Protocol Callback

The resulting path is:

```text
transport input
      ↓
network_session
      ↓
network_stream
      ↓
protocol framing / read_stream
      ↓
network_stream_data
      ↓
network_server callback
```

The callback boundary is therefore different from the socket-read boundary: data reaches the application after stream and protocol processing.

#### Relation to TLS and Protocol Framing

The session abstraction connects the earlier TLS-accept boundary to the protocol-framing boundary:

```text
accept / TLS accept
        ↓
network_session
        ↓
producer
        ↓
transport / security read
        ↓
network_stream
        ↓
event_queue
        ↓
consumer
        ↓
protocol detection / framing
        ↓
application callback
```

The event machinery does not need to know protocol message boundaries. Transport/security handling, stream accumulation, protocol interpretation, and application dispatch remain separate responsibilities.

### Protocol Detection and Dispatch Boundary

`network_protocol_group` is the boundary between accumulated bytes and a concrete `network_protocol`.

```text
network_stream
      ↓
accumulated bytes
      ↓
network_protocol_group::is_kind_of()
      │
      ├── more data
      ├── matched protocol
      └── invalid / no match
      ↓
network_protocol
      ↓
read_stream()
```

The group determines whether the available input is sufficient to identify a protocol and selects the protocol object that can consume it. This keeps protocol recognition out of the generic session and queue machinery.

#### Detection Is Incremental

Protocol detection operates on the bytes currently accumulated in the stream. A recognizer may require more input before a decision can be made.

```text
read event
   ↓
network_stream
   ↓
current accumulated bytes
   ↓
is_kind_of()
   ├── more_data → keep accumulating
   ├── matched   → protocol::read_stream()
   └── invalid   → error / discard path
```

This is especially important for stream transports, where a single read may contain only a prefix of a recognizable protocol unit.

#### Detection and Framing Are Separate Decisions

Protocol detection answers:

> Which protocol should interpret these bytes?

Protocol framing answers:

> How many bytes form the next complete unit of that protocol?

```text
bytes
  ↓
protocol detection
  ↓
concrete protocol
  ↓
protocol framing / read_stream
  ↓
message boundary
```

The distinction prevents `network_stream` from becoming a collection of protocol-specific parsers. The stream layer accumulates data and provides the handoff boundary; the concrete protocol interprets its own framing.

#### Relation to the Layered Framing Model

The detection boundary sits between generic session handling and protocol-specific framing:

```text
TCP / TLS / UDP input
        ↓
network_session
        ↓
network_stream
        ↓
protocol_group
        │
        ├── detect
        ↓
concrete protocol
        │
        ├── HTTP/1.x
        ├── HTTP/2
        ├── TLS
        └── other registered protocols
        ↓
protocol framing
```

The overall processing model is therefore:

```text
transport delivery
      ↓
session scheduling
      ↓
byte accumulation
      ↓
protocol recognition
      ↓
protocol framing
      ↓
application/protocol message
```



## Flow

### TCP

```text
multiplexer
    ↓
read event
    ↓
network_server
    ↓
network_session::produce()
    ↓
plain/TLS read
    ↓
network_stream
    ↓
event queue
    ↓
network_session::consume()
    ↓
protocol group
    ↓
application
```

### UDP / DTLS

```text
UDP event
    ↓
session lookup / creation
    ↓
plain/DTLS datagram processing
    ↓
protocol processing
    ↓
application
```

### Multiple protocol messages in one read

```text
one socket read
       │
       ▼
┌─────────────────────────────┐
│ message A │ message B │ ... │
└─────────────────────────────┘
       │
       ├── consume A
       │
       └── preserve B ...
```

### Partial message

```text
read #1
   ↓
partial message
   ↓
network_stream retains it
   ↓
read #2
   ↓
complete message
   ↓
protocol dispatch
```

These two cases explain why `network_stream` must retain state across individual I/O events.




## Study Path

The server applets provide a useful progression from direct socket-event
handling toward the shared server abstraction:

```text
tcpserver1 / udpserver1
        │
        └── direct multiplexer-oriented processing

tcpserver2 / udpserver2
        │
        └── network_server orchestration

tlsserver / dtlsserver
        │
        └── secure socket adapters and session processing

HTTP server applets
        │
        └── application-protocol consumption
```

Read these examples to follow how an I/O event becomes session work, how
partial stream input is retained, how multiple protocol units are consumed,
and why accept/TLS-handshake work is separated from ordinary session
consumption.

Useful source anchors:

```text
sdk/net/server/
  network_server.*
  network_session.*
  network_session_manager.*
  network_stream.*
  network_protocol.*
  network_protocol_group.*
  server_conf.*
  types.hpp

sdk/net/basic/
  server_socket_adapter.*
  server_socket_builder.*
  openssl/
  trial/
```

## Current Integration Boundaries

The common server path manages stream sessions and datagram sessions. Its UDP
event path obtains the generic datagram session; when the selected socket
supports TLS, that session follows the DTLS path. The manager header declares
a QUIC accessor type and method, but the generic manager has no QUIC map
member or method definition, and `network_server` does not use a
QUIC-specific session path.

QUIC packet and stream machinery exists in its own implementation area. The
presence of a QUIC socket or packet class should therefore not be read as
proof that QUIC has been integrated into the common `network_server`
session lifecycle.

The HTTP server illustrates the same boundary at the application layer: its
builder can request a Trial QUIC listener and `h3` ALPN, but its request
consumer currently dispatches HTTP/1.1 and HTTP/2 only. HTTP/3 frame and
QPACK components are separate from that request-consumption path.

These boundaries are part of understanding how the layers meet. Detailed
source findings—such as registry lifecycle defects—belong in the
[network-session architecture review](../../review/network-session-architecture.md),
not in this study narrative.

## Related topics

```text
                         network_server
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                ▼
             TLS             DTLS         application
              │                │           protocols
              ▼                ▼                │
             TCP              UDP               ▼
                                              HTTP
                                                │
                                               HTTP/2
```

QUIC is related to the transport/security side but should remain a bounded adjacent topic until its integration with the common server/session model is complete.


## Reading the six-stage Network data path

Read the common Network framework as six adjacent processing boundaries.
The adapter is selected through the common adapter structure: Plain, OpenSSL,
and Trial are adapter choices beneath the same Net orchestration, not
independent Network frameworks.

```text
network_server
    |
    v
network_wire_stream
    |
    v
TLS Adapter (Plain / OpenSSL / Trial)
    |
    v
network_stream
    |
    v
network_protocol
    |
    v
protocol_stream
    |
    v
application callback
```

### Read direction

Each arrow is a queue handoff. The producer at a boundary places data into
the next stage's input queue; the next stage consumes that queue according to
its own framing and ownership rules.

```text
socket Receive
    |
    v
network_server / network_session coordination
    |
    v
network_wire_stream.get_read_queue().produce(...)
    |
    v
Plain / TLS Adapter consumes Wire input
    |
    v
network_stream.get_read_queue().produce(...)
    |
    v
network_protocol detects and frames
    |
    v
protocol_stream.get_read_queue().produce(...)
    |
    v
application callback
```

The server coordinates Session lifetime and event scheduling. The socket
Receive path therefore does not bypass Session coordination to mutate a
stream queue directly. The adapter boundary converts wire bytes into
cleartext Network bytes; Protocol processing then converts those bytes into
complete logical units. A transport read, TLS record, Network buffer, and
Protocol message are not interchangeable boundaries.

### Send direction

The reverse direction is a separate sequence of output queues and
transformations:

```text
application output
    |
    v
protocol_stream.get_send_queue()
    |
    v
network_protocol serializes / frames
    |
    v
network_stream.get_send_queue()
    |
    v
Plain / TLS Adapter prepares wire output
    |
    v
network_wire_stream.get_send_queue()
    |
    v
network_server native socket Send
```

A queue accessor exposes a stage boundary; it does not erase the stage's
specific semantics. Wire output carries transport-ready bytes and async Send
leases. Network output carries cleartext and may carry close/abort
dispositions. Protocol output carries typed logical output units. Preserve
FIFO order, partial progress, ownership, and completion/retirement rules
when following an item across these boundaries.

### Queue ownership and inspection guide

- `network_wire_stream`, `network_stream`, and `protocol_stream` expose
  the Read and Send queue interfaces through their common stream queue
  composition.
- Read-side inspection should follow `get_read_queue()` to identify the
  producer, consumer, and queue-node lifetime at each stage.
- Send-side inspection should follow `get_send_queue()` and then the
  stage-specific preparation/flush or async lease API. The typed Send queues
  are not one interchangeable untyped list.
- The shared `network_protocol` describes protocol behavior and may be
  shared across Sessions. Mutable per-connection protocol state belongs to
  `network_protocol_session`; do not infer that the shared protocol object
  owns a per-connection queue.
- `network_session` coordinates the per-connection handoffs and lifetime.
  It is not a seventh byte-processing stage.

When studying an implementation, trace both directions through the call
sites rather than inferring a complete handoff from inheritance or from the
presence of matching accessor names. In particular, distinguish queue
operations from the synchronization, lease, partial-progress, and shutdown
logic owned by each stream.

