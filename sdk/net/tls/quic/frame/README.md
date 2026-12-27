## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1107                    │
│ Source base : Revision 1158                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# QUIC frame implementation

## 1. Role

The frame layer represents individual QUIC transport/control units and their encoding/decoding behavior. Frames are assembled into packets by the packet layer; they do not own packet numbers, packet headers, or packet protection.

## 2. Data Model

The frame family includes ACK, CRYPTO, STREAM/HTTP3_STREAM, PADDING, PING, RESET_STREAM, STOP_SENDING, CONNECTION_CLOSE, NEW_TOKEN, NEW_CONNECTION_ID, and HANDSHAKE_DONE-related frames.

- **CRYPTO** carries TLS handshake bytes with an offset, not TLS records.
- **STREAM** carries stream ID, offset/length information, and stream data.
- **ACK** carries acknowledgement ranges for received QUIC packets.
- **Control frames** update transport state, flow control, connection IDs, or termination.

Concrete frame bodies use binary field-layout logic from the I/O layer where applicable. `hotplace::io::payload` describes and serializes declared fields; QUIC frame classes define which fields and conditional portions belong to each frame type.

## 3. Behavior Model

```text
TLS handshake bytes
  -> CRYPTO frame: offset + byte range
  -> frame serialization
  -> packet frame collection
  -> QUIC packet header / packet number / protection
  -> UDP datagram
```

On input, packet processing authenticates/decrypts the packet and parses frames; CRYPTO data is delivered to TLS handshake processing according to its offset/reassembly rules. STREAM data is delivered to QUIC stream handling. Frame parsing therefore feeds transport/session state, not directly the HTTP router.

### Variable-length integer parsing and input boundaries

The frame reader first decodes the frame type with quic_read_vle_int(), then dispatches to the type-specific body parser. The first byte determines the integer width from its two high bits:

| Prefix bits | Encoded width |
|---|---:|
| 00 | 1 byte |
| 01 | 2 bytes |
| 10 | 4 bytes |
| 11 | 8 bytes |

The parser requires pos < size before reading the first byte. If the prefix announces more bytes than remain in the input, it rejects the truncated value. This protects the frame-type boundary before any frame-specific body parser runs.

```text
frame input [pos, size)
       |
       v
read first byte (pos must be < size)
       |
       v
prefix -> width 1 / 2 / 4 / 8
       |
       v
remaining bytes >= width?
       |
    +--+--+
    |     |
   yes    no
    |     |
    v     v
decode   reject truncated integer
frame type
    |
    v
type-specific frame body
```

The helper validates the available input range; the caller still owns frame-specific semantic checks, length limits, and connection-state validation.

### Real-code example: frame parsing feeds transport/session state

The QUIC/TLS composer path in `sdk/net/basic/trial/trial-socket-composer.md` illustrates the sender side: handshake bytes are wrapped in CRYPTO frames, while transport/control data uses QUIC frames. On receive, the packet layer authenticates and parses the packet before CRYPTO bytes return to TLS handshake processing and STREAM bytes go to stream handling.

```text
TLS handshake bytes -> CRYPTO frame -> QUIC packet -> UDP
UDP -> packet authentication/decryption -> frame parser
  -> CRYPTO: TLS handshake reassembly
  -> STREAM: QUIC stream handling
```

This layer boundary explains why a frame parser does not directly invoke the HTTP router. For HTTP/3 unidirectional streams, the stream consumer retains raw absolute offsets and incrementally identifies the stream type only after offset zero is contiguous. QPACK encoder/decoder stream parsing uses a non-destructive complete-instruction prefix before invoking the existing decoder. In an Insert Without Name Reference instruction, the declared name length covers raw name bytes; the following value is a separate string literal. A partial name or value is left for a later receive rather than passed to the decoder.

The current HTTP/3 components are not evidence of a complete end-to-end HTTP/3 server.

## 4. Relationships
- `quic_frame.hpp/.cpp`, `quic_frame_builder.hpp/.cpp`, `quic_frames.hpp/.cpp`.
- `quic_frame_ack.*`, `quic_frame_crypto.*`, `quic_frame_stream.*`, `quic_frame_http3_stream.*`, and the internal `quic_qpack_stream_preflight.hpp` helper.
- `quic_frame_connection_close.*`, `quic_frame_reset_stream.*`, `quic_frame_stop_sending.*`.
- [QUIC overview](../README.md) and [packet implementation](../packet/README.md).
- [QUIC packet publisher](../../quic_packet_publisher.md) and [TLS session support](../../session/README.md).
- `sdk/io/basic/payload.hpp/.cpp` — reusable binary payload field-layout support.
- `sdk/net/http/http3/` — HTTP/3-specific stream frames and frame consumers.

## 5. References
- [RFC 9000 — QUIC transport](https://www.rfc-editor.org/rfc/rfc9000)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
