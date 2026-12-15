# HTTP Server

> Edition 1 · Revision 1150
> Source base : Revision 1150
> Documented with GPT-6 — concepts, learning & examples

## Context

The HTTP server is best understood as an application-facing orchestration
layer. It connects a selected socket backend and the common `network_server`
execution model to HTTP request processing and the application's handler.

It is not itself a replacement for the network/session layer, nor is it only
an HTTP parser:

```text
application handler
       ▲
       │ request / response
       │
   HTTP server
       │
       ├── HTTP/1.1
       ├── HTTP/2
       └── HTTP/3 boundary
       │
 network_server
       │
 session / stream / event
       │
 selected socket adapter
       │
 TCP / TLS or QUIC / UDP
```

The first learning step is to keep three responsibilities distinct:
transport execution, HTTP framing, and application routing. For HTTP/1.1, the `Expect: 100-continue` exchange makes that boundary visible: the server may complete header parsing before it has a complete request body, but it must not call the application handler with a partial request.

## Learning Path

Follow a request from the network event toward application meaning:

```text
network event
     ↓
network_session / network_stream
     ↓
HTTP protocol recognition
     ↓
HTTP message or HTTP/2 stream state
     ↓
http_request
     ↓
http_router
     ↓
application handler
     ↓
http_response
```

A socket read is not an HTTP message boundary. TCP may split one request over
several reads or deliver several requests in one read. The network stream
preserves bytes until the HTTP protocol can identify a complete message and
consume only that portion.

HTTP/2 adds another layer: a connection carries frames for multiple streams,
and a request may be assembled from HEADERS and DATA frames. The HTTP/2 session
owns that protocol state; the router receives the resulting request object.

## Conceptual Model

### HTTP server and network server

`http_server` owns HTTP-facing configuration, protocol objects, routing, and
the application consumer. `network_server` owns listening sockets, event
processing, sessions, stream accumulation, and protocol dispatch.

```text
http_server
   │
   ├── HTTP/1.1 protocol
   ├── HTTP/2 protocol
   ├── router / ACL
   └── application consumer
   │
   ▼
network_server
   │
   ├── multiplexer
   ├── network_session
   ├── network_stream
   └── server_socket
```

This separation lets HTTP interpret transport data without owning socket
lifecycle or event scheduling.

### Socket adapter selection

The HTTP builder receives a `server_socket_adapter` explicitly through
`set(adapter)`. It does not make an implicit global choice between providers.
The adapter is a backend boundary that creates and manages concrete sockets
for the requested scheme.

```text
http_server_builder.set(adapter)
                 │
        ┌────────┴────────┐
        ▼                 ▼
 OpenSSL adapter      Trial adapter
        │                 │
 TLS / DTLS sockets   TLS / DTLS / QUIC sockets
        └────────┬────────┘
                 ▼
           network_server
```

OpenSSL and Trial are sibling adapters under the common Net abstractions.
The Trial adapter is not the entire Net implementation. The OpenSSL adapter
delegates TLS/DTLS protocol handling to OpenSSL; the Trial adapter selects
hotplace's in-tree TLS/DTLS/QUIC protocol path. QUIC socket construction is
available through the Trial provider, not the OpenSSL provider.

### HTTP protocol families

HTTPS over TCP and HTTP/3 over QUIC have different framing boundaries:

```text
HTTP/1.1 or HTTP/2
        ↓
    TLS records
        ↓
     TCP stream

HTTP/3
        ↓
   HTTP/3 frames
        ↓
    QUIC streams
        ↓
   QUIC packets
        ↓
       UDP
```

HTTP/2 uses HPACK for header compression. HTTP/3 uses QPACK. HTTP/3 frames
are carried on QUIC streams; they are not carried in TLS records.

## Structural Model

### Builder configuration

`http_server_builder` is the configuration boundary for:

- explicit socket adapter;
- IPv4 / IPv6 listeners;
- plain HTTP and HTTPS listeners and their ports;
- HTTP/1.1, HTTP/2, and HTTP/3 options;
- TLS certificate, private key, cipher list, and peer verification;
- content encoding and application callback.

The builder starts listeners only when at least one address family is enabled.
Plain HTTP uses the configured HTTP port. HTTPS and the HTTP/3 listener use
the configured HTTPS port.

The HTTP/3 listener setup is nested under HTTPS configuration: both
`enable_https(true)` and `enable_h3(true)` are needed to enter that path.
The builder requests `socket_scheme_quic` for the HTTP/3 service and selects
`h3` ALPN. For HTTPS, it selects `h2` when HTTP/2 is enabled, otherwise
`http/1.1`.

ALPN selection describes the configured secure endpoint. It does not prove
that a matching application protocol handler is registered or that requests
can be consumed end to end.

### Protocol registration and dispatch

The current server path registers the HTTP/1.1 protocol with
`network_server` and adds HTTP/2 when its configuration is enabled.
Incoming data is first checked as HTTP/1.1; otherwise, the HTTP/2 session
handles it when HTTP/2 is enabled.

```text
network event
     │
     ▼
HTTP/1.1 recognition
     │
     ├── recognized ──► http_request::open()
     │
     └── not recognized
               │
               ▼
         HTTP/2 session
               │
               ▼
          http_request
```

The application callback runs only when a request object is available. HTTP/2
may need more than one frame or event before a complete request can be
delivered.

### Router as the application boundary

`http_router` maps a request to an application response:

```text
http_request
     │
     ▼
authentication lookup
     │
     ├── required → resolver
     │                ├── accepted → continue
     │                └── rejected → authentication response
     │
     ▼
URI handler lookup
     │
     ├── explicit handler
     ├── HTML document fallback
     └── 404 handler
     │
     ▼
http_response
```

The router connects URI handlers, status handlers, and authentication
providers. Static HTML is a fallback after an explicit URI handler is not
found. HTTP/2 server push is associated with the document-serving path when
the session and configuration permit it.

`http_resource` is different from application content storage. It provides
protocol-oriented names and predefined data such as status text, methods,
frame information, and HPACK/QPACK static tables. Application documents are
handled by `html_documents` and the router.

## Protocol Flows

### HTTP/1.1 over HTTPS

```text
client
  │
  │ TCP + TLS
  ▼
server_socket / network_server
  │
  ▼
network_session / network_stream
  │
  ▼
HTTP/1.1 framing
  │
  ├── complete request ──► http_router ──► application handler
  │
  └── Expect: 100-continue + body pending
         │
         ▼
     header-complete state
         │
         ├── body already queued ──► complete request (no interim response)
         │
         └── body still pending
                │
                ▼
           http_protocol session feature creates 100 Continue
                │
                ▼
           network_server forwards protocol control bytes
                │
                ▼
           client sends body
                │
                ▼
           complete request ──► http_router ──► application handler

Unsupported expectation / HTTP/1.0 Expect
         │
         ▼
     417 Expectation Failed + connection close
```

If the server cannot write the interim response, it marks the session for closure rather than leaving the client waiting.

### HTTP/2 over HTTPS

```text
client
  │
  │ TCP + TLS, ALPN h2
  ▼
network_server
  │
  ▼
network_session
  │
  ▼
http2_session
  │
  ├── frame processing
  ├── HPACK
  └── stream/request assembly
  │
  ▼
http_request → http_router → application
```

The HTTP/2 session owns frame and stream state. A single TCP read may contain
multiple HTTP/2 frames, and a request can span multiple frames.

### HTTP/3 and QUIC boundary

```text
http_server_builder
  │
  ├── HTTPS enabled
  ├── H3 enabled
  └── Trial QUIC socket selection
          │
          ▼
      QUIC listener
          │
          X  no HTTP/3 request-consumption path
```

The builder can configure an HTTP/3/QUIC listener and `h3` ALPN, and the
source contains HTTP/3 frame and QPACK components. However,
`http_server::startup_server()` registers HTTP/1.1 and optional HTTP/2
protocol handlers, while `http_server::consume()` dispatches HTTP/1.1 and
HTTP/2 only. The HTTP/3 frame model is therefore not yet connected to the
same application request/response flow.

## Study Path

Use the examples in a progression from HTTP objects to the server boundary:

1. `testcase_http.cpp` — URI, request/response objects, authentication, and
   HTML document handling.
2. HTTP/2 frame examples — how SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY,
   and ALTSVC are represented.
3. `testvector_http2.cpp` — how encoded frames enter a network session and
   are consumed by `http2_session`.
4. `test/applet/httpserver1` and `httpserver2` — how the HTTP application
   is connected to the common network server with the selected socket
   adapter.

For packet-level study, follow the corresponding PCAPNG and SSLKEYLOG
material. Treat each capture as an example of one concrete exchange, not as
proof that every HTTP protocol family has a complete server integration.

## Related Topics

- [Network Server](../network_server/README.md) — session, event, and stream
  processing.
- [TLS](../tls/README.md) — HTTPS protection and TLS handshake semantics.
- [HTTP/2](../http2/README.md) and [HPACK](../hpack/README.md) — HTTP/2
  framing and header compression.
- [QUIC](../quic/README.md) and [HTTP/3](../http3/README.md) — the separate
  HTTP/3 transport and framing model.
- Source details: `sdk/net/http/`, `sdk/net/basic/`, and
  `sdk/net/server/`.
- [HTTP Server Integration Review](../../review/http-server-integration.md) —
  caller-selected adapters, listener configuration, and protocol dispatch.
