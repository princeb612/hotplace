## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1107                    │
│ Source base : Revision 1150                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# HTTP/2 frame and protocol implementation

## 1. Role

`http2` implements HTTP/2's binary frame model, connection-preface recognition, frame parsing/serialization, per-stream state, and HPACK integration. It connects the generic network stream/protocol layer to the shared HTTP request/response model and then to the HTTP server's application callback/router path.

## 2. Data Model

### Frame model

Every HTTP/2 frame starts with a fixed 9-byte header: 24-bit payload length, type, flags, and a 31-bit stream identifier. Concrete frame classes represent the body according to type and flags.

- `DATA` carries message body bytes.
- `HEADERS` and `CONTINUATION` carry compressed header-block fragments.
- `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PUSH_PROMISE`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, and `ALTSVC` represent control, flow-control, or extension frames.

Not every frame belongs to one request/response. The frame type and stream identifier distinguish message-contributing frames from connection/stream control.

### Payload representation

Concrete frame bodies use `hotplace::io::payload` to declare binary fields and conditional groups. For example, DATA represents optional Pad Length, data, and padding; HEADERS represents optional padding/priority fields and the compressed header fragment.

The reusable `payload` codec belongs to `sdk/io/basic`. It describes field layouts; it does not own HTTP/2 state transitions or HTTP request semantics.

### Shared HTTP objects

`http_uri`, `http_header`, `http_request`, and `http_response` are the shared HTTP semantic model, not HTTP/2 frame classes. A request carries URI/method, initial header fields, body data, and a distinct HTTP/2 trailer-field collection exposed by `get_http_trailer()`; an HTTP/2 response also retains the stream context required by the response path.

### Session objects

```text
network_session
  ├─ raw network_stream
  └─ optional http2_session
       ├─ stream ID -> flags / initial fields / body / trailer fields
       └─ HPACK dynamic-table state

http2_protocol : network_protocol
  └─ connection preface and frame boundaries
```

The generic `network_session` owns transport buffering and lifetime. `http2_session` tracks HTTP/2-specific connection/stream processing and HPACK state. They are associated layers, not duplicate versions of the same session.

## 3. Behavior Model

### Frame serialization boundary

```text
concrete http2_frame object
          |
          v
payload fields / conditional groups
          |
          v
encoded or decoded frame body
          |
          v
HTTP/2 frame header + body
          |
          v
complete HTTP/2 frame bytes
```

The shared `hotplace::io::payload` codec describes field layout. The HTTP/2 frame class supplies the type-specific layout; the codec does not decide connection or stream state transitions.

### From incoming bytes to router

```text
network_server producer
  -> network_session::produce()
  -> network_stream (_stream: raw bytes)
  -> http2_protocol identifies preface / frame-length boundaries
  -> frame parser
  -> http2_session consumes frames
       ├─ HEADERS + CONTINUATION assembly
       ├─ HPACK decode and dynamic-table updates
       ├─ DATA body accumulation
       └─ stream/message completion checks
  -> shared http_request (URI + headers + body)
  -> http_server consume/application callback
  -> optional http_router::route(request)
  -> selected handler callback
  -> http_response
  -> HTTP/2 response HEADERS/DATA frames
  -> network/session send path
```

A socket read may contain part of a frame or multiple frames. Frame length, not read boundaries, determines frame parsing. The fixed 9-byte frame header supplies a 24-bit payload length; the parser must wait for the declared payload before decoding the frame body. A HEADERS block can span CONTINUATION frames, and a request can span multiple frames; completion depends on header-block and stream flags. One frame is not one request.

### Per-frame to per-request state transition

```text
one complete framing unit delivered to http_server::consume()
  (initial preface + SETTINGS together; subsequent frames individually)
  -> http2_session::consume()
  -> _headers[stream_id] holds the in-progress http_request
  -> HEADERS / CONTINUATION: decode into initial fields or the separate trailer collection
  -> initial header block END_HEADERS: mark the initial field section complete
  -> DATA: append decoded content octets (padding is excluded by the DATA frame decoder)
  -> validate Content-Length against accumulated DATA content octets
       overrun -> RST_STREAM(PROTOCOL_ERROR), erase this stream, do not dispatch
       END_STREAM with mismatch -> RST_STREAM(PROTOCOL_ERROR), do not dispatch
  -> accumulated flags contain END_HEADERS and END_STREAM?
       yes -> copy request to caller; erase _headers/_flags entry
       no  -> return no request for this frame
  -> http_server invokes the configured callback only for a non-null request
```

The source does not build a separate byte buffer named as an assembled header block in `http2_session`: each HEADERS or CONTINUATION frame is handed to its compressed-header reader, and decoded initial fields or trailer fields are appended to separate collections on the same stream-indexed `http_request` while the HPACK dynamic table is shared by the session. The initial pseudo-headers remain in the common header collection; `http_request::get_method()` reads `:method`, while `:path` is also opened into `http_uri`. Later HEADERS blocks are retained through `http_request::get_http_trailer()` and are not merged into the initial header collection. DATA frames append decoded body content; padding octets do not enter the request body. When the initial field section is complete, a present Content-Length is parsed as a decimal value; identical repeated field lines are accepted, while malformed, overflowing, or conflicting values are rejected. The session counts accumulated DATA content octets, resets only the affected stream with RST_STREAM/PROTOCOL_ERROR on an overrun or an END_STREAM underrun, and does not publish the malformed request. A valid request is copied out only after the stream has observed `END_HEADERS` and `END_STREAM`. This describes the current implementation's request-exposure predicate and the HTTP-IG-46 message checks; other stream-state and protocol conformance rules remain separately scoped.

The frame parser, HPACK decoder, and `http2_session` therefore have separate responsibilities. A valid frame can be a control frame rather than a request fragment; an individual decoded header fragment does not by itself complete a request; and a completed request still needs the HTTP server callback before application routing occurs.

The router is not reached directly by the frame parser. The HTTP server's consume path must receive a completed HTTP request and dispatch it through the configured application callback; the application may call `http_router` or handle the request itself.

### Content-Length and trailer-field separation

RFC 9113 §8.1.1 ties the request's Content-Length to the sum of DATA frame content octets. The HTTP/2 DATA decoder removes the optional Pad Length and padding before exposing `get_data()`; only those decoded application bytes are appended to `http_request::get_content()`.

```text
initial HEADERS block
  -> initial request fields
  -> Content-Length declaration
             |
             v
DATA frame 1 -> decoded content bytes --+
DATA frame 2 -> decoded content bytes --+--> accumulated body octets
             |                                  |
             |                                  +--> greater than declared
             |                                  |       -> RST_STREAM(PROTOCOL_ERROR)
             |                                  |
             |                                  +--> END_STREAM
             |                                          exact match -> complete
             |                                          mismatch    -> RST_STREAM
             v
trailing HEADERS block
  -> http_request::get_http_trailer()
  -> never merged into get_http_header()
```

A missing Content-Length imposes no length comparison. A zero value is valid when the request ends without DATA. Identical repeated decimal Content-Length field lines are treated as one agreed value; conflicting, empty, non-decimal, comma-combined, or overflowing values are rejected. The stream reset is scoped to that request stream; it does not require closing the HTTP/2 connection.

The GPT study group `testcase_gpt_http2_message.cpp` exercises these boundaries with independent `http2_session` instances. It covers zero-length completion, multi-frame bodies, identical and conflicting repeated lengths, absent length, padded DATA, trailer separation, short and long bodies, malformed length values, and successful use of a later stream after a reset. See [HTTP GPT testcases](../../../../test/testcase/net/gpt/README.md#http2-inbound-request-message-assembly--content-length-and-trailers).

### Enabling HTTP/2

`http_server_builder`'s `enable_h2(true)` configures the HTTP server for HTTP/2, but the option alone is not a frame parser or a router invocation. The configured server must also use a compatible transport/protocol setup (normally HTTPS with ALPN negotiation for HTTP/2, or the applicable prior-knowledge path), register the HTTP/2 protocol/session path, and then process bytes through the flow above. TLS negotiates the application protocol; HTTP/2 session processing interprets frames after the transport/session path delivers them. A successful TLS handshake by itself does not mean an HTTP/2 request has been assembled.

### HPACK boundary

HTTP/2 frames determine the stream and boundaries of compressed header fragments. HPACK interprets the field representations and updates its compression context. The resulting fields populate the shared HTTP model; the HTTP router works with request semantics, not raw HPACK instructions.

### Real-code entry point: completed request dispatch

`test/applet/httpserver2/run_server.cpp` illustrates the application boundary after HTTP/2 framing and session assembly. The callback does not parse frames itself; it receives a completed request, routes it, and sends the response on the same session:

```cpp
case mux_read:
    if (request) {
        http_response response(request);
        _http_server->get_http_router().route(session, request, &response);
        response.respond(session);
    }
    break;
```

This makes the layer boundary visible: HTTP/2 frame parsing, CONTINUATION handling, HPACK decoding, and request-completion state belong to the SDK; the applet handles application routing and response submission. The builder setup in `simple_http2_server()` selects the OpenSSL or trial socket scheme and configures the HTTP server. The callback excerpt alone does not configure HTTP/2.
## 4. Relationships
- `http2_frame.hpp/.cpp`, `http2_frame_builder.hpp/.cpp`, and `http2_frame_*.hpp/.cpp` — frame serialization and parsing.
- `http2_protocol.hpp/.cpp` — protocol recognition and frame framing.
- `http2_session.hpp/.cpp` — per-stream state and request assembly.
- `sdk/io/basic/payload.hpp/.cpp` — binary field-layout codec.
- [HTTP core model](../http-core-model.md), [HTTP protocol stack](../http-protocol-stack.md), and [HTTP server](../README.md).
- [HPACK](../hpack/README.md) and [compression](../compression/README.md).
- [Network session](../../server/network_session.md), [stream/protocol](../../server/network-stream-and-protocol.md), and [network server](../../server/README.md).
- `test/testcase/net/http/testcase_http2_frame.cpp` and `testvector_http2.cpp` — source-level frame/vector cases.

## 5. References
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
