# HTTP/3 — Frame Model and Integration Boundary

> Edition 1 · Revision 1149
> Source base : Revision 1149

## Context

HTTP/3 is the application protocol carried by QUIC. In this project, its meaningful
relationship is not simply `HTTP/3 → QUIC`, but a chain in which QUIC provides the
transport and stream machinery, while HTTP/3 defines the HTTP-specific streams,
frames, control information, and connection semantics above it.

```text
HTTP/2
  │
  └── Header Block ── HPACK

HTTP/3
  │
  ├── Request / Response Streams
  ├── HTTP/3 Frames
  ├── Control Stream
  └── QPACK
          │
          ▼
        QUIC
          │
        UDP
```

The current source contains an HTTP/3 frame area, but this document does
**not** describe HTTP/3 as a completed implementation. Its purpose in Edition 1 is
to preserve the current study boundary and the relationship between HTTP/3, QUIC,
and QPACK. The HTTP server builder can select a QUIC service and `h3` ALPN, but the
current `http_server::consume()` path dispatches HTTP/1.1 and HTTP/2 requests; it does
not yet provide an equivalent HTTP/3 request-consumption path.

## Learning Path

HTTP/3 is easiest to approach after the HTTP/2 frame model, HPACK, and QUIC
streams are understood. Start with the HTTP/3 frame boundary, then follow
HEADERS into QPACK and DATA into the message body. Next, connect those frames
to QUIC streams and distinguish them from QUIC packets and TLS handshake
CRYPTO frames.

The HTTP/3 area is a connected study and implementation area; the presence
of frame and QPACK components should not be read as a completed HTTP/3 server
stack.

## Conceptual

The important distinction is between the transport supplied by QUIC and the HTTP
semantics supplied by HTTP/3.

- **QUIC** provides streams, packet transport, reliability, ordering within streams,
  and transport-level control.
- **HTTP/3 frames** carry HTTP protocol information over QUIC streams.
- **Control Stream** carries connection-level HTTP/3 control information.
- **QPACK** provides the header-field representation mechanism for HTTP/3.
- **Request/response streams** carry the HTTP message exchange using HTTP/3 frames.

The most important relationship for this project is therefore:

```text
QUIC stream
    │
    ▼
HTTP/3 frame sequence
    │
    ├── HEADERS ──► QPACK encoded field section
    ├── DATA
    └── other HTTP/3 control frames
```

HTTP/3 should not be used as a second name for QUIC. The two layers have different
responsibilities and should remain separate in the documentation.

### Reading Path

The simplest way to enter this topic is to start where QUIC has already delivered
ordered stream bytes:

```text
QUIC packet / protection
        ↓
QUIC stream delivery
        ↓
HTTP/3 frame boundary
        ↓
HTTP/3 control / request semantics
        ↓
HTTP message meaning
```

QPACK belongs at the header-field representation boundary inside this path. It
does not replace HTTP/3 semantics, and it does not become part of QUIC transport.

Its relationship to HPACK is useful for orientation: both address efficient HTTP
header-field representation, but QPACK is defined for HTTP/3 and the QUIC
multiplexed transport model rather than being an HTTP/2 HPACK implementation
carried forward unchanged.

## Cross-Topic Boundary

At the protocol level, HTTP/3 starts at the QUIC stream boundary rather than at a TCP byte-stream boundary. In the current hotplace server integration, the QUIC endpoint configuration exists one step earlier, while HTTP/3 request dispatch remains a study/implementation boundary. QUIC owns packetization, transport state, and stream delivery; HTTP/3 interprets stream bytes as HTTP/3 frames and control/request semantics.

```text
UDP
 ↓
QUIC packet / frame
 ↓
QUIC stream
 ↓
HTTP/3 frame
 ↓
HTTP semantics
```

TLS remains part of QUIC's handshake and key-material path, but HTTP/3 does not consume ordinary TLS records. This distinction is important when relating the HTTP/3, QUIC, and TLS documents.

## Structural

The current HTTP/3 source area is organized around frame representation and frame
construction. There is no registered HTTP/3 `network_protocol` or end-to-end request dispatcher in the server path.

```text
sdk/net/http/http3/

http3_frame
    │
    ├── DATA
    ├── HEADERS
    ├── SETTINGS
    ├── GOAWAY
    ├── CANCEL_PUSH
    ├── MAX_PUSH_ID
    ├── PUSH_PROMISE
    ├── PRIORITY_UPDATE
    ├── ORIGIN
    ├── METADATA
    └── UNKNOWN
```

The frame layer uses QUIC-style variable-length integers for HTTP/3 frame type and
length fields. A builder is also present for constructing frame representations.

Current source anchors:

- `sdk/net/http/http3/`
- `sdk/net/http/http3/http3_frame.*`
- `sdk/net/http/http3/http3_frames.*`
- `sdk/net/http/http3/http3_frame_builder.*`
- `sdk/net/http/http3/types.hpp`

These names are navigation anchors only; the conceptual roles above are the stable
part of this document.

## Flow

### Receiving HTTP/3 data

```text
QUIC stream bytes
      │
      ▼
HTTP/3 frame boundary
      │
      ├── type
      ├── length
      └── payload
             │
             ▼
       frame interpretation
             │
       ┌─────┴─────┐
       ▼           ▼
    HEADERS       DATA
       │           │
       ▼           ▼
     QPACK       content
```

### HTTP/3 and QUIC

```text
HTTP request
     │
     ▼
HTTP/3 stream
     │
     ▼
HTTP/3 frames
     │
     ▼
QUIC stream data
     │
     ▼
QUIC packetization / protection
     │
     ▼
UDP
```

This flow is useful for keeping ownership clear: packetization and protection
belong to QUIC/TLS documentation; HTTP message framing belongs here.

## Study Path

### Compare HPACK and QPACK

Keep the HTTP header problem constant while changing the surrounding protocol:

```text
HTTP/2 frame
    ↓
Header Block
    ↓
HPACK

HTTP/3 frame
    ↓
Field Section
    ↓
QPACK
    ↓
QUIC stream
```

HPACK and QPACK solve related representation problems, but they belong to
different protocol contexts and have different compression-state rules.

### Follow the surrounding layers

Useful study anchors:

- HTTP/2 frame model: `test/testcase/net/http/testcase_http2_frame.cpp`
- HTTP/2 vectors: `test/testcase/net/http/testvector_http2.cpp`
- HPACK examples: `test/testcase/net/hpack/`
- QUIC packet and stream model: `sdk/net/tls/quic/`
- HTTP/3 frame model: `sdk/net/http/http3/`
- QUIC capture replay: `test/testcase/quic/testvector_pcap.cpp` and
  `testvector_pcap_http3.yml`

The QUIC capture example is useful for following the packets and streams that
carried HTTP/3 data. The broader construction walkthrough in
`testcase_construct_quic.cpp` is source material, but its invocation is
commented out in the normal QUIC testcase dispatcher.

## Cross-Topic Study

```text
HTTP/3 application semantics
          │
          ▼
HTTP/3 frames
          │
          ├── HEADERS → QPACK field section
          └── DATA    → body bytes
          │
          ▼
QUIC stream reassembly
          │
          ▼
QUIC frames / packets
          │
          ▼
UDP transport

TLS 1.3 handshake bytes
          │
          ▼
QUIC CRYPTO frames
          │
          ▼
QUIC packet protection
```

This separates the application framing from the transport and security
mechanisms. TLS provides handshake semantics and key-schedule material;
QUIC carries those handshake bytes and owns packet protection; HTTP/3
interprets the resulting QUIC stream bytes.

## Following a Captured Exchange

The current HTTP/3 capture replay path reads QUIC packet items through
`quic_packets::read()`. It follows QUIC packet protection, CRYPTO/STREAM
processing, and stream state, but does not call `http3_frame::read()` or
decode QPACK field sections. The TLS 1.3 item handler in that capture path
does not feed ordinary TLS records into the TLS record parser.

```text
HTTP/3 capture
      ↓
PCAPNG / key log
      ↓
QUIC packet replay
      ↓
QUIC CRYPTO / STREAM state
      ↓
HTTP/3 stream bytes
      X
HTTP/3 frame / QPACK decoding
```

The distinction is between reconstructing the QUIC transport that carried
HTTP/3 and interpreting the HTTP/3 frames and QPACK data carried by its
streams. The current replay path demonstrates the former, not the latter.

## Current Integration Boundary

The source contains HTTP/3 frame representations and QPACK components, but
the common HTTP server path is not an end-to-end HTTP/3 request path.
`http_server_builder` can request a Trial QUIC listener and `h3` ALPN;
`http_server::startup_server()` registers HTTP/1.1 and optional HTTP/2
protocol handlers, and `http_server::consume()` dispatches HTTP/1.1 and
HTTP/2 only. HTTP/3 frame parsing, QPACK decoding, and application request
dispatch are not connected through that server path.

HTTP/3 is therefore a meaningful study and source area, but the presence of
frame classes, a QUIC listener option, or QUIC capture replay should not be
read as a completed HTTP/3 server implementation.

## Related Documents

```text
HTTP/2 ──► HPACK
   │
   ▼
HTTP/3 ──► QPACK
   │
   ▼
 QUIC ──► TLS ──► UDP
```

- HPACK: header compression in HTTP/2
- HTTP/2: HTTP/2 frame and protocol context
- QPACK: header compression for HTTP/3
- QUIC: transport and packet/frame layer
- TLS: cryptographic handshake and protection used by QUIC

## Publication

```text
┌──────────────────────────────────────┐
│ hotplace study                       │
│ Edition 1 · Revision 1149            │
│ Documented with GPT-6                │
│ — study, reconstruction & review     │
└──────────────────────────────────────┘
```
