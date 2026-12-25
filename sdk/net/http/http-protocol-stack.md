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

# HTTP protocol stack

## 1. Role

The HTTP layer interprets complete byte-stream units produced by the Network framing path. HTTP/1.x uses message framing; HTTP/2 uses connection-preface and frame framing, then assembles frames into stream-level requests.

## 2. Data model

| Component | Responsibility |
|---|---|
| `network_stream` | Accumulated cleartext input and ordered cleartext output |
| `network_protocol_group` | Shared registry used to identify a protocol |
| `http_protocol` | HTTP/1.x recognition and message framing |
| `http2_protocol` | HTTP/2 preface and frame boundaries |
| `protocol_stream` | Complete protocol units delivered to the consumer |
| `http2_session` | Per-connection HTTP/2 stream assembly and HPACK context |
| `http_request` / `http_response` | HTTP semantic messages and response construction |

The HTTP/1.x parser derives framing from the supplied input buffer. It does not retain a per-connection parser cursor on the shared Protocol object. HTTP/2 request assembly state belongs to the connection's `http2_session`.

## 3. Network-to-HTTP path

```text
socket
  │
  ▼
network_wire_stream
  │
  ▼
Plain / TLS Adapter
  │
  ▼
network_stream
  │
  ▼
network_protocol_group
  │
  ├─ http_protocol  ──> complete HTTP/1.x message
  │
  └─ http2_protocol ──> complete HTTP/2 frame
                           │
                           ▼
                     protocol_stream
                           │
                           ▼
                    http_server callback
                           │
             ┌─────────────┴──────────────┐
             ▼                            ▼
       http_request                 http2_session
       HTTP/1.x                     HTTP/2 frame assembly
```

The Network layer does not dispatch one socket read as one request. It accumulates cleartext, asks the selected Protocol parser for progress, and publishes only the exact completed unit. Incomplete bytes remain queued; a trailing unit is parsed in a later pass.

## 4. HTTP/1.x message framing

```text
accumulated bytes
       │
       ▼
header terminator (CRLF CRLF)
       │
       ▼
field-specific body framing
       │
       ├─ incomplete → retain input
       │
       └─ complete → exact message prefix
                         │
                         ▼
                  http_request::open()
                         │
                         ▼
                  application callback
```

The parser distinguishes header completion from full-message completion. When an HTTP/1.1 request contains an `Expect` field and its framed body is incomplete, it can report a call-local header-ready event without consuming the request. The HTTP server inspects the accumulated bytes at that boundary:

- a valid `100-continue` expectation receives one interim response;
- an unsupported expectation receives a final 417 response;
- a malformed expectation receives a final 400 response.

When the complete request is already present in the same input batch, the expectation is handled at the completed-request boundary before application routing.

Framing behavior must be read with the actual parser and its tests. The presence of an HTTP/1.x adapter alone does not imply support for every possible transfer-coding or malformed-length combination.

## 5. HTTP/2 frame and request assembly

```text
connection preface / SETTINGS
             │
             ▼
         HTTP/2 frames
             │
             ▼
       http2_protocol
       (one frame unit)
             │
             ▼
       http2_session::consume()
             │
       ┌─────┼───────────────┐
       ▼     ▼               ▼
    HEADERS CONTINUATION    DATA
       │     │               │
       └──┬──┘               │
          ▼                  ▼
    shared HPACK         append body
    decode context           │
          │                  │
          └────────┬─────────┘
                   ▼
           per-stream request
                   │
          END_HEADERS and
           END_STREAM seen?
             ┌─────┴─────┐
            yes          no
             │            │
             ▼            ▼
        expose request  retain stream state
```

The protocol/framing layer emits one HTTP/2 frame at a time, not one request. `http2_session` indexes request assembly by stream ID. HEADERS and CONTINUATION fragments contribute decoded fields to the same request; DATA appends body bytes. HPACK dynamic-table state is shared at the connection level, not duplicated per stream.

The current request-exposure condition is that the accumulated stream flags contain both `END_HEADERS` and `END_STREAM`. The session then returns the request and erases that stream's assembly state. A `RST_STREAM` clears the stored request state without exposing a completed request. This describes the implemented request-publication condition; it is not a claim that the path validates every HTTP/2 conformance rule.

SETTINGS, PING, GOAWAY, RST_STREAM, and WINDOW_UPDATE affect connection or stream behavior rather than directly contributing request body bytes.

## 6. HTTP/3 boundary

The source includes HTTP/3 frame representations and QPACK components, but the complete server request/response path is not equivalent to the HTTP/1.x or HTTP/2 path above.

```text
QUIC stream bytes
       │
       ▼
HTTP/3 frame boundaries
       │
       ▼
QPACK field-section decoding
       │
       ▼
HTTP semantics / request lifecycle
```

QUIC packet boundaries are not HTTP/3 frame boundaries. Frame parsing and QPACK decoding alone do not establish a complete HTTP/3 server transaction.

## 7. Related material

- [HTTP overview](README.md), [HTTP core model](http-core-model.md), and [HTTP server/client flow](http-server-client.md).
- [HTTP/1.x](http1/README.md), [HTTP/2](http2/README.md), and [HTTP/3](http3/README.md).
- [Network stream and protocol](../server/network-stream-and-protocol.md) — cleartext queues and stateless protocol framing.
- [Network Session](../server/network_session.md) — per-connection queue and HTTP/2 compatibility state.
- `test/applet/httpserver1/run_server.cpp` and `test/applet/httpserver2/run_server.cpp` — application callback examples.
- `test/testcase/net/gpt/` — HTTP framing, field semantics, and HTTP/2 request-assembly scenarios.

## 8. References

- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112) — message framing over a byte stream.
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113) — connection preface, frame structure, streams, and protocol state.
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114) and [RFC 9000 — QUIC](https://www.rfc-editor.org/rfc/rfc9000) — HTTP/3 framing and transport boundaries.
