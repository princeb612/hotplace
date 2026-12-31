# HTTP Server

```text
┌──────────────────────────────────────────────┐
│ hotplace study                               │
│ Edition 2 · Revision 1165                    │
│ Source base : Revision 1165                  │
│ Documented with GPT-6                        │
│ — concepts, learning & examples              │
└──────────────────────────────────────────────┘
```

## Context

The HTTP server is the application-facing layer above the common Network Server. It connects the selected socket adapter and transport/session path to HTTP request processing, routing, and the application handler.

```text
application handler
       ▲
       │ http_request / http_response
       │
   HTTP server
       │
       ├── HTTP/1.1 message framing
       ├── HTTP/2 frame + stream assembly
       └── HTTP/3 / QUIC setup boundary
       │
   network_server
       │
   network_session
       │
   network_wire_stream
       │
   Plain / TLS Adapter
       │
   network_stream
       │
   network_protocol → protocol_stream
       │
   TCP / TLS or QUIC / UDP
```

Keep three responsibilities distinct: transport execution, HTTP framing, and application routing.

## Learning path

Follow a request from the network event toward application meaning:

```text
network event / completion
          │
          ▼
network_session::produce()
          │
          ▼
network_wire_stream → Adapter → network_stream
                                      │
                                      ▼
                              HTTP Protocol framing
                                      │
                                      ▼
                                protocol_stream
                                      │
                                      ▼
                               http_server callback
                                      │
                       ┌──────────────┴──────────────┐
                       ▼                             ▼
                HTTP/1.x message              HTTP/2 frame
                       │                             │
                       ▼                             ▼
                http_request::open()          http2_session
                       │                       request assembly
                       └──────────────┬──────────────┘
                                      ▼
                                  http_request
                                      │
                                      ▼
                                  http_router
                                      │
                                      ▼
                              application handler
                                      │
                                      ▼
                                 http_response
```

A socket read is not an HTTP message boundary. TCP may split one request over several reads or deliver multiple messages in one read. HTTP/2 adds frame boundaries and per-stream request assembly.

## HTTP server and Network Server

`http_server` owns HTTP-facing configuration, protocol registration, routing, and the application consumer. `network_server` owns listeners, event processing, Sessions, stream queues, and transport lifecycle.

```text
http_server
   ├── HTTP/1.1 protocol
   ├── HTTP/2 protocol (when enabled)
   ├── router / ACL
   └── application consumer
             │
             ▼
network_server
   ├── Multiplexer
   ├── network_session_manager
   ├── network_protocol_group
   └── Plain / TLS Adapter
```

The shared `network_protocol` definitions are registered in the server's Protocol group. The Session supplies accumulated input; it does not retain a selected Protocol parser or a per-connection parser cursor. `http_server::start()` starts the prepared consumer/event loops. `stop()` delegates to `network_server::close()` and clears the active handles, so it is terminal for those prepared services rather than a pause that can resume the same handles.

## Socket adapter selection

The HTTP builder receives a `server_socket_adapter` explicitly through `set(adapter)`. The adapter creates and manages concrete sockets for the requested scheme.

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

OpenSSL and Trial are sibling adapters under the common Network abstractions. The OpenSSL adapter delegates TLS/DTLS handling to OpenSSL; the Trial adapter uses hotplace's in-tree TLS/DTLS/QUIC path. QUIC socket construction is provided by the Trial adapter.

## HTTP protocol families

```text
HTTP/1.1 or HTTP/2
        │
        ▼
    TLS records
        │
        ▼
     TCP stream

HTTP/3
        │
        ▼
   HTTP/3 frames
        │
        ▼
    QUIC streams
        │
        ▼
   QUIC packets
        │
        ▼
       UDP
```

HTTP/2 uses HPACK for header compression. HTTP/3 uses QPACK. HTTP/3 frames are carried on QUIC streams, not in TLS records.

## Builder configuration

`http_server_builder` configures the socket adapter, address families, listener ports, HTTP versions, TLS credentials and peer verification, content encoding, and the application callback.

- Listener creation requires at least one address family to be enabled.
- Plain HTTP uses the configured HTTP port.
- HTTPS uses TLS over TCP; ALPN selects `h2` when HTTP/2 is enabled, otherwise `http/1.1`.
- The HTTP/3 setup is nested under HTTPS configuration. Both HTTPS and HTTP/3 must be enabled; the builder requests `socket_scheme_quic` and selects `h3` ALPN.

ALPN describes the configured secure endpoint. It does not prove that a corresponding application request handler is connected end to end.

With the Trial adapter, if ClientHello carries ALPN and no protocol matches the builder's endpoint policy, the TLS handshake ends with fatal `no_application_protocol` before HTTP request dispatch. The regression cases cover an HTTP/1.1-only endpoint rejecting `h2` and an HTTP/2-only endpoint rejecting `http/1.1`.

## Protocol registration and dispatch

`http_server::startup_server()` registers the HTTP/1.1 Protocol and adds the HTTP/2 Protocol when enabled. The consumer receives completed protocol units and selects the corresponding HTTP path:

```text
completed protocol unit
          │
          ▼
http_server::consume()
          │
          ├─ HTTP/1.1
          │      └─ http_request::open()
          │
          └─ HTTP/2
                 └─ http2_session::consume()
                         │
                         ▼
                    http_request
```

For HTTP/1.1, the parser can report a header-ready boundary before the body is complete. The HTTP server checks framing and expectation semantics at that boundary:

```text
HTTP/1.1 header-ready
          |
          v
Content-Length + Transfer-Encoding?
    +-- yes --> 400 / close [stop]
    |
    +-- no
          |
          v
       parse Expect
          |
    +-----+----------------------+----------------------+
    |                            |                      |
 malformed                  unsupported             supported
    |                            |                      |
    v                            v                      v
400 / close [stop]         417 / close [stop]      100-continue?
                                                     /       \
                                                   yes        no
                                                    |          |
                                                    v          |
                                             send 100 once     |
                                                    |          |
                                                    +-----+----+
                                                          |
                                                          v
                                                continue body framing
                                                          |
                                                          v
                                               complete request -> router
```

A malformed expectation receives 400; an unsupported expectation receives 417. A valid `100-continue` request receives one interim response while the body is pending; the marker is retired when the complete request reaches the application boundary. Ambiguous Content-Length plus Transfer-Encoding framing is rejected with 400 before body dispatch. The completed request is passed to application routing only after its framing boundary is reached.

HTTP/2 may need several frames or events before a request can be delivered. Its session owns per-stream assembly and shared HPACK dynamic-table context.

## Router as the application boundary

```text
http_request
     │
     ▼
authentication lookup
     │
     ├─ required → resolver
     │                ├─ accepted → continue
     │                └─ rejected → authentication response
     │
     ▼
URI handler lookup
     │
     ├─ explicit handler
     ├─ HTML document fallback
     └─ 404 handler
     │
     ▼
http_response
```

The router connects URI handlers, status handlers, and authentication providers. Static HTML is a fallback after an explicit URI handler is not found. HTTP/2 server push is associated with the document-serving path when the session and configuration permit it.

`http_resource` provides protocol-oriented names and predefined data such as status text, methods, frame information, and HPACK/QPACK static tables. Application documents are handled by `html_documents` and the router.

## Protocol flows

### HTTP/1.1 over HTTPS

```text
client
  │
  ▼
TCP + TLS
  │
  ▼
Network Session queues / Adapter
  │
  ▼
HTTP/1.1 message framing
  │
  ▼
http_request
  │
  ▼
http_router → application handler
  │
  ▼
http_response
  │
  ▼
Network Session → TLS Adapter → TCP
```

### HTTP/2 over HTTPS

```text
client
  │
  ▼
TCP + TLS, ALPN h2
  │
  ▼
Network Session queues / Adapter
  │
  ▼
HTTP/2 frame framing
  │
  ▼
http2_session
  ├── frame processing
  ├── HPACK
  └── stream/request assembly
          │
          ▼
http_request → http_router → application
```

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
          X
   no HTTP/3 request-consumption path
```

The builder can configure an HTTP/3/QUIC listener and `h3` ALPN, and the source contains HTTP/3 frame and QPACK components. However, `http_server::startup_server()` registers HTTP/1.1 and optional HTTP/2 Protocol handlers, while `http_server::consume()` dispatches HTTP/1.1 and HTTP/2 only. The HTTP/3 frame model is therefore not connected to the same application request/response flow.

## Study path

1. `testcase_http.cpp` — URI, request/response objects, authentication, and HTML document handling.
2. HTTP/2 frame examples — SETTINGS, HEADERS, CONTINUATION, DATA, GOAWAY, and ALTSVC.
3. `testvector_http2.cpp` — encoded frames entering a Network Session and being consumed by `http2_session`.
4. `test/applet/httpserver1` and `httpserver2` — application integration with the common Network Server and selected socket adapter.

For packet-level study, follow the corresponding PCAPNG and SSLKEYLOG material. Each capture documents one concrete exchange; it does not prove that every HTTP protocol family has complete server integration.

## Related topics

- [Network Server](../network_server/README.md) — Session, event, and stream processing.
- [TLS](../tls/README.md) — HTTPS protection and TLS handshake semantics.
- [HTTP/2](../http2/README.md) and [HPACK](../hpack/README.md) — HTTP/2 framing and header compression.
- [QUIC](../quic/README.md) and [HTTP/3](../http3/README.md) — HTTP/3 transport and framing.
- [HTTP protocol stack](../../sdk/net/http/http-protocol-stack.md) — parser and request assembly boundaries.
- Source details: `sdk/net/http/`, `sdk/net/basic/`, and `sdk/net/server/`.
