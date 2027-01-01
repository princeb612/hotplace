## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1166                    │
│ Source base : Revision 1166                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# HTTP/2 frame and protocol implementation

## 1. Role

`http2` implements HTTP/2's binary frame model, connection-preface recognition, frame parsing/serialization, per-stream state, and HPACK integration. It connects the generic network stream/protocol layer to the shared HTTP request/response model and then to the HTTP server's application callback/router path.

## 2. Data Model

### Frame model

Every HTTP/2 frame starts with a fixed 9-byte header: 24-bit payload length, type, flags, and a 31-bit stream identifier. Concrete frame classes represent the body according to type and flags. The reserved high bit in the 32-bit wire field is ignored before the identifier is used by the frame codec or protocol/session dispatch; the remaining 31 bits determine the stream identity.

- `DATA` carries message body bytes.
- `HEADERS` and `CONTINUATION` carry compressed header-block fragments.
- `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PUSH_PROMISE`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, and `ALTSVC` represent control, flow-control, or extension frames.

Not every frame belongs to one request/response. The frame type and stream identifier distinguish message-contributing frames from connection/stream control.

### Payload representation

Concrete frame bodies use `hotplace::io::payload` to declare binary fields and conditional groups. For example, DATA represents optional Pad Length, data, and padding; HEADERS represents optional padding/priority fields and the compressed header fragment.

The reusable `payload` codec belongs to `sdk/io/basic`. It describes field layouts; it does not own HTTP/2 state transitions or HTTP request semantics.

### Shared HTTP objects

`http_uri`, `http_header`, `http_request`, and `http_response` are the shared HTTP semantic model, not HTTP/2 frame classes. A request carries URI/method/header/body data; an HTTP/2 response also retains the stream context required by the response path.

### Session objects

```text
network_session
  ├─ raw network_stream
  └─ optional http2_session
       ├─ stream ID -> flags / partial headers / body state
       ├─ reset-stream IDs retained as closed-stream identities
       ├─ connection + stream send/receive flow-control windows
       ├─ pending response DATA, resumed by WINDOW_UPDATE
       ├─ inbound decoder dynamic table (connection-scoped)
       └─ outbound encoder dynamic table (connection-scoped)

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

A frame body reader must propagate the result of every `payload::read()` call. Fixed-size bodies validate their exact or minimum payload length before exposing decoded fields: PRIORITY is five octets, RST_STREAM is four, and GOAWAY begins with two four-octet identifiers. HEADERS and PUSH_PROMISE validate the fixed fields selected by PADDED / PRIORITY flags before exposing the compressed fragment. A malformed body therefore returns a decode error instead of appearing to be a successfully decoded frame.

The protocol receive path decodes the complete frame before creating or updating the stream's request-assembly state. A frame-body decode failure returns before the request, END_STREAM, trailer, or header-block state is committed. This is a frame parsing boundary; it does not replace the separate HPACK compression-error, CONTINUATION sequencing, stream lifecycle, or connection/stream error-dispatch rules.

For SETTINGS, the frame reader bounds the body to the payload length declared in the 9-byte frame header. The payload must contain complete six-octet identifier/value tuples; an ACK frame must have an empty payload. Each tuple is copied from the bounded input range before network-byte-order conversion. The protocol path requires stream identifier zero for both ACK and non-ACK SETTINGS frames; a non-zero identifier produces a connection-level GOAWAY with `PROTOCOL_ERROR`. A malformed payload, including a non-empty ACK payload, produces a connection-level GOAWAY with `FRAME_SIZE_ERROR`. The frame codec consumes one complete frame at a time; the protocol stream layer separates coalesced frames using their declared lengths. For `SETTINGS_ENABLE_PUSH`, the received value describes the peer's willingness to receive server push and is retained as session state. The server's own SETTINGS response is independent of that peer preference: this implementation sends value `0` and never echoes `1`, as required for a server by RFC 9113 §6.5.2. A peer value of `1` remains valid; values other than `0` or `1` cause a connection `PROTOCOL_ERROR`.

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
       ├─ DATA body accumulation and receive-window accounting
       ├─ connection/stream WINDOW_UPDATE generation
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
  -> http2_protocol::consume()
  -> parse the complete frame header and type-specific body
       failure -> return decode error; do not create/update stream request state
       success
         -> locate/create _headers[stream_id]
         -> HEADERS / CONTINUATION: decode this frame's fragment into that request
         -> DATA: append this frame's body bytes
         -> update header-block, body-length, and END_STREAM state
         -> request complete?
              yes -> copy request to caller; erase completed stream assembly state
              no  -> return no request for this frame
  -> http_server invokes the configured callback only for a non-null request
```

The source does not build a separate byte buffer named as an assembled header block in `http2_session`: each HEADERS or CONTINUATION frame is handed to its compressed-header reader, and decoded fields are added to the same stream-indexed `http_request` while the HPACK dynamic table is shared by the session. The decoded pseudo-headers remain in the common header collection; `http_request::get_method()` reads `:method`, while `:path` is also opened into `http_uri`. DATA frames append body content. Completion is tracked by OR-ing frame flags for that stream; the request is copied out only after **both** `END_HEADERS` and `END_STREAM` have been observed. `RST_STREAM` clears the stored stream state without returning a request. This describes the current implementation's request-exposure predicate, not a claim that every HTTP/2 stream-state or conformance rule is validated here.

### Closed streams after RST_STREAM

When an inbound RST_STREAM closes a stream, the session retains its stream identifier after erasing the request assembly and per-stream flow-control state. A later frame on that identifier must not create a new request or recreate stream state.

The closed-stream path uses RFC 9113 §5.1's minimal-processing option for frames that arrive after closure:

- DATA is discarded as application content, but its complete flow-controlled payload length (including Pad Length and padding) is checked against and consumed from the connection receive window. Only connection-level credit is returned; no stream window is recreated.
- HEADERS, CONTINUATION, and PUSH_PROMISE compressed fragments are decoded against the connection-scoped inbound HPACK table, with decoded fields discarded. This keeps compression state synchronized without exposing a second request.
- PRIORITY remains accepted on the closed stream and does not change stream state.
- Other frames on the retained closed-stream identifier do not recreate request assembly state.

This is deliberately narrower than a complete HTTP/2 stream-state machine. It covers identity retention after a received RST_STREAM and the required minimal processing of the tested in-flight frame classes. Stream-ID monotonicity, idle/reserved/half-closed transitions, GOAWAY admission/drain, and connection-versus-stream error dispatch remain separate findings.


### HTTP/2 request field-section validation

After HPACK decoding, the protocol receive path validates the request field section before returning a completed request to the HTTP server callback:

- Field names must be non-empty lowercase HTTP field-name tokens. Field values reject all CTL octets except interior HTAB, reject DEL, and reject leading or trailing SP / HTAB; interior SP and HTAB remain valid, as do `obs-text` octets (`0x80`–`0xff`). Empty field values remain valid. The common `http_header` collection's case-insensitive storage is not used to normalize malformed uppercase wire names into acceptance.
- Request pseudo-fields are limited to `:method`, `:scheme`, `:path`, and `:authority`. They must precede regular fields and must not be duplicated, including when a field section spans HEADERS and CONTINUATION frames.
- An ordinary request requires one valid method token, one syntactically valid `:scheme`, and one `:path`. The method uses HTTP's case-sensitive token grammar; extension methods remain valid tokens. For `http` / `https`, authority information can be carried by `:authority` or by `Host` when `:authority` is absent; if both are present, their normalized values must agree. A request with neither is rejected. When no authority information exists for another scheme, `:authority` is omitted.
- Except for asterisk-form OPTIONS, `:path` follows HTTP's `absolute-path` plus optional query grammar. The path must begin with `/`; path/query characters follow URI `pchar` rules, and every percent escape must contain two hexadecimal digits. A fragment delimiter, raw whitespace, backslash, or other character outside the grammar is rejected. Percent-encoded octets remain encoded in the request target.
- Asterisk-form requests use `:path = "*"` only with method OPTIONS and without `:authority`. An ordinary CONNECT request requires `:authority` with an explicit host and port, and omits `:scheme` and `:path`.
- Connection-specific fields (`connection`, `proxy-connection`, `keep-alive`, `transfer-encoding`, and `upgrade`) are rejected. The HTTP/2 `te` field is accepted only with the `trailers` value.
- A malformed field section is not returned to application dispatch; the current stream receives RST_STREAM with PROTOCOL_ERROR.

The validation state is applied while HEADERS and CONTINUATION fragments are decoded, so pseudo-field order and uniqueness span the complete field section rather than one frame. Trailer pseudo-fields are rejected, and a trailing HEADERS block must carry END_STREAM on its opening HEADERS frame; the stream is reset with PROTOCOL_ERROR if that flag is absent. Trailer fields are retained in the separate trailer collection: even routing/framing names such as Host and Content-Length cannot overwrite the initial request headers or alter the already-established target/message boundary.

**Boundary:** Host / `:authority` syntax and normalized consistency, method-token syntax, and the request-target path/query grammar are validated at the completed request field-section boundary. TLS authenticated-server identity and deployment authority policy remain separate from these checks; this section does not claim complete HTTP/2 field-section conformance.

The frame parser, HPACK decoder, and `http2_session` therefore have separate responsibilities. A valid frame can be a control frame rather than a request fragment; an individual decoded header fragment does not by itself complete a request; and a completed request still needs the HTTP server callback before application routing occurs.

The router is not reached directly by the frame parser. The HTTP server's consume path must receive a completed HTTP request and dispatch it through the configured application callback; the application may call `http_router` or handle the request itself.

### Enabling HTTP/2

`http_server_builder`'s `enable_h2(true)` configures the HTTP server for HTTP/2, but the option alone is not a frame parser or a router invocation. The configured server must also use a compatible transport/protocol setup (normally HTTPS with ALPN negotiation for HTTP/2, or the applicable prior-knowledge path), register the HTTP/2 protocol/session path, and then process bytes through the flow above. TLS negotiates the application protocol; HTTP/2 session processing interprets frames after the transport/session path delivers them. A successful TLS handshake by itself does not mean an HTTP/2 request has been assembled.

### HPACK boundary

HTTP/2 frames determine the stream and boundaries of compressed header fragments. HPACK interprets the field representations and updates its compression context. The resulting fields populate the shared HTTP model; the HTTP router works with request semantics, not raw HPACK instructions.

The `http2_session` owns two directional HPACK contexts: one for decoding peer request headers and one for encoding local response headers. Each is shared by streams on that connection, but entries learned in one direction are not visible in the other. A peer `SETTINGS_HEADER_TABLE_SIZE` constrains the local outbound encoder; the inbound decoder retains its independently configured capacity.

### Connection and stream flow control

RFC 9113 flow control is directional and has two independent windows:

```text
peer -> server DATA:
    connection receive window  ─┐
    stream receive window      ─┴─ both debit the DATA payload length
                                  (Pad Length + data + padding)
                                  |
                                  v
                         request buffer accepts bytes
                                  |
                    +-------------+-------------+
                    |                           |
             WINDOW_UPDATE(0)          WINDOW_UPDATE(stream)

server -> peer response:
    HEADERS (not flow-controlled)
          |
          v
    DATA chunks <= min(connection send window,
                       stream send window,
                       16,384 octets)
          |
          +-- no credit --> retain remaining DATA by stream
          |
          +-- WINDOW_UPDATE / SETTINGS delta --> resume
```

The `http2_session` starts both peer-facing send windows at 65,535 octets. A peer `SETTINGS_INITIAL_WINDOW_SIZE` changes every active stream send window by the signed difference between the new and previous values; it does not change the connection window. Negative stream windows are retained and block DATA until later credit makes them positive. Connection and stream `WINDOW_UPDATE` increments are checked independently against the 31-bit maximum.

The local receive connection window starts at 65,535 octets and the server advertises a 10 MiB initial stream window. Once DATA has been accepted into the in-progress request buffer, the protocol returns connection credit and, while the peer's sending side remains open, stream credit. The DATA frame decoder exposes only application bytes through `get_data()`: it strips the optional Pad Length octet and trailing padding, and rejects a Pad Length that exceeds the remaining payload. Flow-control accounting still uses the entire DATA payload length, including Pad Length and padding, rather than only the application body. A final DATA frame returns connection credit but does not send a redundant stream update. A DATA frame that exceeds the remaining connection receive window produces a connection-level FLOW_CONTROL_ERROR.

`WINDOW_UPDATE` has exactly four payload octets. The reserved high bits in the frame-header stream identifier and 31-bit increment are ignored; an increment of zero is a PROTOCOL_ERROR at the corresponding connection/stream scope, a wrong payload length is a connection FRAME_SIZE_ERROR, and a window overflow is FLOW_CONTROL_ERROR (GOAWAY for the connection, RST_STREAM for a stream). Empty DATA with END_STREAM can be emitted even when no flow-control credit remains.

This is the flow-control layer, not the complete HTTP/2 stream-state machine. Unknown/idle/closed stream classification, broader RST_STREAM lifecycle behavior, and GOAWAY Last-Stream-ID / terminal connection-close handling remain separate HTTP/2 findings. The receive-side update policy treats bytes copied into the request accumulator as consumed; it does not introduce a streaming request-body API or a total request-body memory limit.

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

### Accept-Encoding response negotiation

`http_response::get_response_h2()` applies the same Accept-Encoding quality-selection rules as the HTTP/1.1 response path. It combines repeated field occurrences, parses qvalues, gives explicit coding entries precedence over the wildcard, and evaluates identity acceptability before selecting a configured coding.

```text
HTTP/2 request HEADERS
  accept-encoding field occurrences
       |
       v
http_header.get_list_value() + qvalue parser
       |
       +-- explicit coding / wildcard quality
       +-- identity default or explicit refusal
       |
       v
configured deflate / gzip candidates
       |
       +-- highest acceptable qvalue
       +-- equal quality: deflate before gzip
       +-- no acceptable representation: 406
       |
       v
HPACK HEADERS + optional compressed DATA
```

- A missing or empty field selects the identity representation.
- A coding with `q=0` is not selected. An explicit coding entry overrides `*`; the wildcard applies only to unlisted configured codings.
- Identity is acceptable by default unless `identity;q=0` is present, or `*;q=0` is present without an explicit identity entry.
- qvalues use thousandths and accept at most three fractional digits. Malformed values do not enable compression.
- When identity and all configured codings are unacceptable, the response emits status 406 and ends the stream on HEADERS without a DATA frame.
- `Vary: Accept-Encoding` and pushed-request negotiation context are separate cache/server-push findings; this section covers ordinary HTTP/2 response selection.

## 4. Relationships
- `http2_frame.hpp/.cpp`, `http2_frame_builder.hpp/.cpp`, and `http2_frame_*.hpp/.cpp` — frame serialization and parsing.
- `http2_protocol.hpp/.cpp` — protocol recognition and frame framing.
- `http2_session.hpp/.cpp` — per-stream state and request assembly.
- `sdk/io/basic/payload.hpp/.cpp` — binary field-layout codec.
- [HTTP core model](../http-core-model.md), [HTTP protocol stack](../http-protocol-stack.md), and [HTTP server](../README.md).
- [HPACK](../hpack/README.md) and [compression](../compression/README.md).
- [Network session](../../server/network_session.md), [stream/protocol](../../server/network-stream-and-protocol.md), and [network server](../../server/README.md).
- `test/testcase/net/http/testcase_http2_frame.cpp` and `testvector_http2.cpp` — source-level frame/vector cases.
- `test/testcase/net/gpt/http2/testcase_gpt_http2_hpack_state.cpp` — directional connection state, peer SETTINGS and CONTINUATION placement.
- `test/testcase/net/gpt/http2/testcase_gpt_http2_flow_control.cpp` — independent connection/stream windows, SETTINGS_INITIAL_WINDOW_SIZE deltas, WINDOW_UPDATE errors, response resumption, receive-window overflow, and padded DATA accounting.
- `test/testcase/net/gpt/http2/testcase_gpt_http2_closed_stream.cpp` — RST_STREAM closed identity, discarded in-flight DATA / HEADERS, HPACK synchronization, PRIORITY allowance, and independent-stream continuity.
- `test/testcase/net/gpt/http2/testcase_http2_request_message.cpp` — request Content-Length and trailer assembly.

## 5. References
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
