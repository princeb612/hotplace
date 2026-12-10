## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1107                    │
│ Source base : Revision 1146                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# QUIC packet implementation

## 1. Role

The packet layer represents QUIC packet variants and their packet-level header/payload encoding. It sits above frame encoding and below session-associated packet publication and protection.

## 2. Data Model

Packet variants include Initial, Handshake, 0-RTT, 1-RTT, Retry, and Version Negotiation. Common packet abstractions, packet collections, and builders compose headers and frame payloads. Packet-number state is associated with QUIC packet-number spaces and session state; it is not a TLS record sequence number or DTLS epoch/sequence pair.

A packet object carries packet-specific header and packet-number fields, but packet-number-space tracking and the applicable protection context come from the QUIC session/publisher path. The packet layer encodes and protects a packet using that supplied state; it does not own the connection-wide packet-number counters. These contexts do not turn QUIC packets into TLS records.

Packet construction combines the packet header, packet-number context, frame payload, and packet-protection output. The order of these operations belongs to Behavior Model.

## 3. Behavior Model

### Initial and TLS-derived packet keys

Initial secrets are derived from the QUIC version's fixed Initial salt and destination connection ID, so Initial protection is available before TLS handshake traffic secrets exist. Handshake and Application packet keys are derived later from TLS 1.3 traffic secrets using QUIC-specific labels. The packet builder consumes the appropriate packet-number space and protection context; these stages do not turn QUIC packets into TLS records.


### Packet-number source and protection-space selection

The packet builder obtains the next packet number from the session using the sending direction and the packet's protection space. It does not borrow the TLS record counter.

When no packet type has been explicitly set, `quic_packet_builder` infers it from the header bits and the session's QUIC version: a QUIC v1 session uses the v1 long-header mapping, while a QUIC v2 session uses the v2 mapping. An explicitly supplied packet type bypasses this inference. The builder's protection-space overload maps Initial, Handshake, and Application Data spaces to their corresponding packet types; 0-RTT remains a distinct packet type even though it shares the Application Data packet-number space with 1-RTT.

During construction, the builder reads the packet number from the session counter for the packet's direction and protection space, then selects the encoded packet-number length. This state is QUIC-specific and must not be confused with TLS record sequence numbers or DTLS record epochs/sequences.

```text
quic_packet_builder
  ├─ Initial packet   -> Initial packet-number counter
  ├─ Handshake packet -> Handshake packet-number counter
  └─ 1-RTT packet     -> Application Data packet-number counter
                           (shared with 0-RTT)
```

The selected full packet number is encoded into the packet header using the packet-number length chosen for that packet. On receive, QUIC reconstructs the full packet number from the truncated value and the expected packet-number state before packet AEAD verification. Packet-number reconstruction and packet protection therefore belong to the QUIC packet path, not the TLS record layer.

### Packet assembly and output boundary

```text
TLS handshake bytes -> CRYPTO frame -----+
                                         |
other transport/control frames ----------+-> packet builder
                                             | header + packet number
                                             | frame payload
                                             v
                                  packet protection/publication
                                             |
                                             v
                                       UDP output path
```

The packet builder encodes packet-level structure; the session/publisher supplies the applicable connection state, packet-number space, payload-size constraints, and protection context. Packet bytes are then handed to the transport send path. A frame encoding by itself is not a packet, and the packet publisher is not itself the UDP socket.

The shared `hotplace::io::payload` abstraction describes binary fields where used by the implementation; it does not replace QUIC-specific packet-header rules, packet-number reconstruction, or protection logic.

### Real-code example: packet keys change with packet-number space

Follow `sdk/net/tls/quic-tls-integration.md` alongside `sdk/net/basic/trial/trial-socket-composer.md` to trace the sender. Initial keys derive from the version salt and destination connection ID; later Handshake/Application keys derive from TLS 1.3 traffic secrets using QUIC-specific labels.

```text
TLS handshake output -> CRYPTO frame -> packet builder
  -> choose direction + packet-number space
  -> QUIC key/IV/header-protection secret
  -> packet protection -> UDP datagram
```

The `tlsserver` applet is a TLS-over-socket example, not a QUIC packet test. Keep the packet path distinct from TLS record framing and from the HTTP/2 applet.

## 4. Relationships
- `quic_packet.hpp/.cpp`, `quic_packets.hpp/.cpp`, `quic_packet_builder.hpp/.cpp`.
- `quic_packet_initial.*`, `quic_packet_handshake.*`, `quic_packet_0rtt.*`, `quic_packet_1rtt.*`, `quic_packet_retry.*`, `quic_packet_version_negotiation.*`.
- [QUIC overview](../README.md) and [frame implementation](../frame/README.md).
- [QUIC packet publisher](../../quic_packet_publisher.md) and [TLS session support](../../session/README.md).
- `sdk/io/basic/payload.hpp/.cpp` — reusable binary field-layout abstraction where used by packet/frame code.
- `../../protection/` — QUIC Initial derivation from the destination connection ID, later TLS-derived QUIC secrets, and the shared cryptographic protection operations.

## 5. References
- [RFC 9000 — QUIC](https://www.rfc-editor.org/rfc/rfc9000)
- [RFC 9001 — Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001)
