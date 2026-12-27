# HTTP/2

**Edition 1 · Revision 1158**

> Source base : Revision 1158

[← Document Guide](../guide/document-guide.md) · [Project document map](../README.md) · [HPACK](../hpack/README.md)

## Context

HTTP/2 is the protocol context in which HPACK appears.

The useful entry point is not HPACK by itself, but the path from an
HTTP/2 frame to the header block carried by that frame, and then to
the HPACK representation of that header block.

```text
HTTP/2 stream
     │
     ├── DATA
     ├── HEADERS
     ├── CONTINUATION
     └── other frames
             │
             │ HEADERS / CONTINUATION
             ▼
        Header Block
             │
             ▼
           HPACK
```

This document makes the **HTTP/2 frame and protocol context** the
protagonist. HPACK details remain in the
[HPACK document](../hpack/README.md).

HTTP/2 is therefore both a topic and a boundary: it explains where
the header block lives, while HPACK explains how that block is
represented.

## Learning Path

Start with the HTTP/2 connection and frame model, then follow how a stream
carries HEADERS and DATA. Study HPACK only after the header-block boundary is
clear: HTTP/2 owns the frame and stream semantics, while HPACK owns the
compressed representation of header fields.

For a broader route, compare HTTP/2/HPACK with HTTP/3/QPACK and then follow
QUIC's transport and TLS handshake boundaries. This helps explain why the
same application-level header problem is represented differently by the two
HTTP protocol families.

## Conceptual

### Frame

An HTTP/2 connection carries protocol information as frames. A frame
provides the transport-level unit used by HTTP/2 streams to carry
different kinds of protocol data.

### HEADERS and Header Block

A HEADERS frame carries header-block information associated with an
HTTP/2 stream. A header block may also continue across CONTINUATION
frames.

Conceptually:

```text
HTTP/2
  │
  └── Stream
       │
       ├── HEADERS
       │     └── Header Block Fragment
       │
       └── CONTINUATION
             └── Header Block Fragment
                         │
                         ▼
                    Header Block
                         │
                         ▼
                       HPACK
```

The important boundary is that **HTTP/2 defines the frame and stream
context**, while **HPACK defines the representation of the header
fields inside the header block**.

### Relationship to HPACK

HPACK is not an alternative HTTP/2 frame type. It is the header
representation mechanism used for HTTP/2 header blocks.

The later HTTP/3 path asks a related question under a different transport model:

```text
HTTP/2
  └── Header Block ──► HPACK

HTTP/3
  └── Field Section ─► QPACK
                       │
                       ▼
                      QUIC
```

This is a conceptual continuation, not a claim that HTTP/3 is implemented by
reusing the HTTP/2/HPACK layer. HTTP/2 owns its frame and stream semantics;
HTTP/3 uses QUIC streams and has its own header-field representation mechanism.

HTTP/2 streams on one connection share the connection's HPACK state. That state is directional: the inbound decoder and outbound encoder have independent dynamic tables. A peer `SETTINGS_HEADER_TABLE_SIZE` value limits the local encoder used for outbound header blocks; it does not change the inbound decoder table. The distinction matters when streams interleave, because stream isolation does not mean each stream owns a separate HPACK table.

The focused examples are `test/testcase/net/gpt/hpack/testcase_gpt_hpack_decoder.cpp` for codec-local behavior and `test/testcase/net/gpt/http2/testcase_gpt_http2_hpack_state.cpp` for connection-level state, peer SETTINGS and header-block update placement.

See [HPACK](../hpack/README.md) for:

- static and dynamic tables
- indexed and literal representations
- string encoding and Huffman coding
- dynamic table state
- encoder/decoder behavior


### Relationship to `network_server` and `http_server`

HTTP/2 does not own socket readiness or session scheduling. The common server layer delivers the input to the HTTP server, and the HTTP server passes an HTTP/2 session to the frame-processing path.

```text
network_server
      ↓
http_server::consume()
      ↓
http2_session
      ↓
HTTP/2 frames
      ↓
HEADERS → header block → HPACK
      ↓
http_request
```

This is the concrete application-facing boundary for the current HTTP/2 server path.

## Cross-Topic Boundary

HTTP/2 begins after the transport/session boundary and defines its own frame, stream, and connection semantics. HPACK belongs specifically to HTTP/2 header-block representation.

```text
network_server
      ↓
TCP / TLS application data
      ↓
HTTP/2 frame
      ├── stream / connection semantics
      └── HEADERS → header block → HPACK
```

`network_server` does not decide what an HTTP/2 frame means, and HPACK does not own the HTTP/2 frame layer. This keeps transport orchestration, HTTP semantics, and header compression as separate concerns.

## Structural

The current source separates HTTP/2-related code from the HPACK
implementation.

```text
sdk/net/http/
├── hpack/
│   └── HPACK implementation
└── http2/
    └── HTTP/2 implementation
```

The current source anchors for HTTP/2 study are:

- `sdk/net/http/http2/`
- `test/testcase/net/http/`

HPACK-related study and verification is also connected through:

- `test/testcase/net/hpack/`
- `sdk/base/encoding/`
- `test/testcase/encode/`

The source names are navigation anchors rather than the subject of
this document. The stable subject is the relationship between
HTTP/2 framing, header blocks, and HPACK.

## Flow

### Receiving headers

```text
HTTP/2 bytes
    │
    ▼
┌──────────────┐
│ Frame parse  │
└──────┬───────┘
       │
       ▼
┌────────────────────┐
│ HEADERS /          │
│ CONTINUATION       │
└─────────┬──────────┘
          │
          ▼
   Header Block
          │
          ▼
      HPACK decode
          │
          ▼
     Header fields
```

### Sending headers

```text
Header fields
      │
      ▼
 HPACK encode
      │
      ▼
 Header Block
      │
      ▼
┌───────────────────┐
│ HEADERS /         │
│ CONTINUATION      │
└─────────┬─────────┘
          │
          ▼
      HTTP/2 bytes
```

The diagrams intentionally describe protocol flow rather than a
specific function-call sequence. Function names may change while
this relationship remains stable.

## Study Path

The HTTP/2/HPACK study is supported by concrete development traces.

### HPACK representation

The project studies the mechanisms needed to turn HTTP header fields
into a compact header block representation.

Current study anchors include the HPACK test cases and RFC-oriented
test vectors under:

- `test/testcase/net/hpack/`
- `test/testcase/encode/`

### Huffman coding

Huffman coding was studied as part of the string representation used
by HPACK.

Current source/test anchors:

- `sdk/base/encoding/`
- `test/testcase/encode/`

The encoding layer is therefore not merely a utility dependency in
the study narrative; it is one of the concrete places where the
HPACK representation can be examined and verified.

### RFC and test-vector work

The project contains RFC-oriented and test-vector-oriented study
around HPACK. These are useful because they connect the conceptual
model to concrete byte sequences.

The same approach is used elsewhere in the project: protocol
understanding is developed alongside executable examples, vectors,
and traffic analysis.

## Cross-Topic Study

HTTP/2 verification sits between protocol-specific vectors and transport captures. Frame tests and HPACK vectors verify deterministic representation, while TLS/PCAP captures can verify the same framing when HTTP/2 runs over a real secure connection.

```text
HTTP/2 frame / HPACK vectors
            │
            ├── deterministic checks
            │
            ▼
        HTTP/2 parser
            ▲
            │
        TLS / PCAPNG
            │
         real traffic
```

PCAPNG belongs to the observation/reproduction boundary; HTTP/2 remains responsible for frame and stream semantics, and HPACK remains responsible for header-block representation.

## Publication

```text
┌──────────────────────────────────────┐
│ hotplace study                       │
│ Edition 1 · Revision 1158            │
│ Documented with GPT-6                │
│ — study, reconstruction & review     │
└──────────────────────────────────────┘
```


## Request message fields, DATA length, and trailers

An HTTP/2 request message is assembled across frames on one stream. The initial HEADERS field section establishes the request fields; DATA frames contribute application content octets; a later HEADERS field section, optionally extended by CONTINUATION frames, can carry trailers. The trailer section is not merged into the initial request header collection.

```text
Stream N
  |
  +-- initial HEADERS / CONTINUATION
  |      +-- request pseudo-fields and ordinary fields
  |      +-- optional Content-Length declaration
  |
  +-- DATA (zero or more)
  |      +-- count data octets, excluding Pad Length and padding
  |
  +-- trailing HEADERS / CONTINUATION (optional)
  |      +-- separate trailer field collection
  |      +-- wait for END_HEADERS before publishing the request
  |
  +-- END_STREAM
         +-- declared length matches -> publish request
         +-- mismatch -> RST_STREAM / PROTOCOL_ERROR
```

For an inbound request, a present Content-Length is compared with the sum of DATA content octets for that stream. Identical repeated decimal values describe the same length; malformed or conflicting values are invalid. An overrun can be rejected as soon as it is observed. An underrun is detected when END_STREAM closes the request. The error is stream-scoped: a malformed request is not published, while other streams on the connection remain independently processable.

The request model exposes initial fields through `get_http_header()` and trailing fields through `get_trailer_header()`. This preserves the field-section boundary for application code. The current regression group is `testcase_http2_request_message()`; it covers zero-length, multi-frame, duplicate/malformed length, absent length, padded DATA, trailers, underrun, overrun, and stream isolation. This section concerns inbound request assembly only; HTTP/2 response status/method framing is a separate concern.
