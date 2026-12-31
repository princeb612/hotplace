## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1165                    │
│ Source base : Revision 1165                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# HTTP

## 1. Role

`sdk/net/http` contains the shared HTTP request/response model, URI and header handling, server/client integration, routing, authentication, version-specific framing, and HPACK/QPACK compression.

HTTP versions use distinct wire paths:

- HTTP/1.x frames textual messages over a TCP byte stream.
- HTTP/2 frames binary messages and assembles requests across streams.
- HTTP/3 frames messages on QUIC streams and uses QPACK.

The first two paths are integrated with the common `network_server` execution model. HTTP/3 frame and QPACK components exist, but the HTTP server does not yet expose the same complete request-consumption path for HTTP/3.

## 2. Data model

```text
Application-facing layer
  http_server / http_server_builder / http_client
  http_router
       |
       v
Shared HTTP message model
  http_request / http_response
  http_uri / http_header
       |
       v
Version-specific protocol components
  HTTP/1.x: http_protocol
  HTTP/2:   http2_protocol + http2_session + HPACK
  HTTP/3:   HTTP/3 frames + QUIC streams + QPACK
```

The common objects represent HTTP semantics, not wire buffers.

- `http_header` preserves ordered field occurrences. `get_all()` returns raw occurrences; `get_list_value()` combines fields whose grammar permits comma-list aggregation. `Set-Cookie` remains occurrence-preserving. HTTP/2 Cookie access combines occurrences with `; `, while `get_all()` retains the original lines.
- `http_uri` owns URI decomposition and query parameters.
- `http_request` and `http_response` represent semantic messages.
- `http_resource` provides protocol-oriented lookup tables such as status phrases, methods, frame names, and HPACK/QPACK static tables.
- `html_documents` provides optional file-backed content for router fallback.

Content encoding of a response body is separate from HPACK/QPACK header compression.

## 3. Server request path

```text
socket / Network Server
        |
        v
network_wire_stream
        |
        v
Plain / TLS Adapter
        |
        v
network_stream
        |
        v
network_protocol_group
        |
        +-- http_protocol  --> HTTP/1.x message
        |
        +-- http2_protocol --> HTTP/2 frame
                                  |
                                  v
                            protocol_stream
                                  |
                                  v
                           http_server::consume()
                                  |
                 +----------------+----------------+
                 |                                 |
                 v                                 v
          http_request::open()              http2_session
                 |                           request assembly
                 +----------------+----------------+
                                  |
                                  v
                             http_request
                                  |
                                  v
                             application callback
                                  |
                                  v
                             http_response
                                  |
                                  v
                         network_session Send path
```

The Network layer owns transport queues and message-boundary dispatch. The HTTP layer converts complete HTTP/1.x messages or HTTP/2 frames into request work. The application callback is the application boundary; routing occurs only if that callback invokes `http_router::route()`.

On HTTP/2, a frame is not a request. `http2_session` maintains per-stream request assembly and shared HPACK dynamic-table context until the implementation's request-completion condition is met.

For HTTP/1.1 requests with an incomplete body and an `Expect` field, the parser can report a header-ready event. The HTTP server inspects the accumulated request and sends 100 Continue, 400, or 417 before waiting for the body as appropriate.

## 4. HTTP server and client

`http_server_builder` configures the selected `server_socket_adapter`, address families, listener ports, HTTP versions, TLS credentials and peer verification, content encoding, and application callback.

- Plain HTTP uses the configured HTTP port.
- HTTPS uses TLS over TCP. ALPN selects `h2` when HTTP/2 is enabled, otherwise `http/1.1`.

For the Trial adapter, a ClientHello ALPN offer with no protocol in common with the configured endpoint policy is rejected with fatal `no_application_protocol` before HTTP request dispatch. The ALPN-less path remains distinct: strict no-match rejection applies only when the client actually sends the ALPN extension.
- HTTP/3 setup requests `socket_scheme_quic` and `h3` ALPN through the Trial adapter when HTTPS and H3 are enabled.

The builder's ability to create a QUIC listener does not establish an HTTP/3 request/response path. `http_server::startup_server()` registers HTTP/1.1 and optional HTTP/2 Protocol handlers; `http_server::consume()` dispatches those paths.

`http_client` composes requests and sends them through the selected client socket path. URI fragments are not transmitted in an HTTP request-target; escaped path octets remain encoded on the wire and are decoded by URI accessors.

## 5. Routing and optional document fallback

```text
http_request
     |
     v
authentication lookup
     |
     +-- required -> resolver
     |                +-- accepted -> continue
     |                +-- rejected -> authentication response
     |
     v
URI handler lookup
     |
     +-- explicit handler
     +-- HTML document fallback
     +-- 404 handler
     |
     v
http_response
```

The callback configured on `http_server` decides whether to invoke the router. Static HTML is a fallback after an explicit URI handler is not found. HTTP/2 server push is associated with the document-serving path when the session and configuration permit it.

## 6. Subdirectory boundaries

- `auth/` — credentials and authentication-provider behavior.
- `compression/` — shared static/dynamic table abstractions and compression-stream support.
- `http1/` — HTTP/1.x framing.
- `http2/` — HTTP/2 frame/protocol/session state.
- `http3/` — HTTP/3 frame representation above QUIC streams.
- `resource/` — status phrases and protocol lookup tables.
- `hpack/` — HTTP/2 header compression.
- `qpack/` — HTTP/3 field compression.

## 7. Related material

- [HTTP core model](http-core-model.md) — request, response, URI, header, routing, and authentication.
- [HTTP server/client flow](http-server-client.md) — builder options, startup, protocol registration, and client path.
- [HTTP protocol stack](http-protocol-stack.md) — Network queue boundaries and HTTP framing.
- [HTTP/1.x](http1/README.md), [HTTP/2](http2/README.md), [HTTP/3](http3/README.md).
- [HPACK](hpack/README.md), [QPACK](qpack/README.md).
- [Network server](../server/README.md) — Multiplexer, Session, queues, and protocol dispatch.
- [Basic socket layer](../basic/README.md) and [TLS/DTLS/QUIC](../tls/README.md) — transport and secure-session integration.
- [HTTP testcase documentation](../../../test/testcase/net/http/README.md), [HPACK tests](../../../test/testcase/net/hpack/README.md), and [QPACK tests](../../../test/testcase/net/qpack/README.md).

## 8. References

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
- [RFC 7541 — HPACK](https://www.rfc-editor.org/rfc/rfc7541)
- [RFC 9204 — QPACK](https://www.rfc-editor.org/rfc/rfc9204)
