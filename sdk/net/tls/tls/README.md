## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1156                    │
│ Source base : Revision 1156                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# TLS message layers

## 1. Role

This directory groups the three core TLS message representations: records, handshake messages, and extensions. They are related but distinct layers. Records provide transport framing, handshake messages represent negotiation units, and extensions carry typed negotiation parameters within applicable handshake messages.

This guide describes the in-tree TLS message/record implementation used by the Trial secure-socket path and by the TLS 1.3 handshake integration for QUIC. It is not the protocol engine used by the OpenSSL socket backend: OpenSSL sockets delegate TLS/DTLS handshake and record processing to OpenSSL's `SSL` / `SSL_CTX` APIs. See [backend selection](../../basic/README.md) for the distinction.

## 2. Data Model

```text
transport bytes
  -> [record]
       -> record fragment
            -> [handshake message]
                 -> type-specific fields
                 -> extension list (where defined)
                      -> extension type + payload
```

The relationship is not a one-to-one nesting in every case: a record can carry non-handshake content, and handshake messages may span record boundaries. Extension parsing is scoped to the message and protocol version that contains it.

## 3. Behavior Model

Incoming bytes are framed into records, protected content is authenticated/decrypted as required, and handshake bytes are parsed into typed messages. The session/handshake logic applies state and role rules; the extension layer decodes typed negotiation data and enforces message- and direction-specific constraints. The protection and session layers then consume negotiated parameters and maintain directional cryptographic state. Outgoing data follows the reverse conceptual direction, but session state decides which messages and extensions are legal at each stage.

QUIC reuses TLS 1.3 handshake semantics but does not use ordinary TLS records for its handshake transport. QUIC carries handshake bytes in CRYPTO frames and has separate packet/frame processing.

## 4. Cross-layer protocol behavior

The TLS implementation has evolved beyond the basic record/handshake/extension parsing model. Several features cross these layer boundaries and should be understood as coordinated flows rather than responsibilities of one message class.

- **Classical and post-quantum key establishment:** the Supported Groups and KeyShare extensions carry group offers and key shares. The group model includes hybrid groups that combine ML-KEM with a classical key-agreement component. Peer-offer parsing, local capability filtering, group selection, key-share encoding, and cryptographic key operations are separate stages. A group being recognized or present in a peer offer does not by itself mean the local backend can execute that exchange.

  A simplified TLS 1.3 key-establishment path is:

  ```text
  Client                                      Server
    |                                           |
    | ClientHello                               |
    |  - supported_groups                       |
    |  - key_share                              |
    |------------------------------------------>|
    |                                           | Check local/backend
    |                                           | group capabilities
    |                                           | Select a group
    |                                           |
    |                         ServerHello       |
    |                         - key_share       |
    |<------------------------------------------|
    |                                           |
    | Derive shared secret                      |
    |<------------------------------------------>|
    |                                           |
    |              TLS 1.3 key schedule         |
    |                         |                 |
    |              Handshake traffic secrets    |
    |              Application traffic secrets  |
    ```

  For a hybrid group, the key-share exchange combines the classical and ML-KEM components before the resulting shared secret is consumed by the TLS key schedule. This diagram omits message details and failure paths; it illustrates the conceptual flow, not a guarantee that every group is available from every cryptographic backend.

- **Post-handshake KeyUpdate:** TLS 1.3 KeyUpdate is represented as a handshake message, but its effect belongs to the directional protection/session state. The implementation checks that the sender has completed Finished, validates the request value, tracks outstanding update requests and response work, and applies a sender-side generation limit. This KeyUpdate lifecycle is TLS-stream specific; DTLS has a distinct ACK/epoch lifecycle, while QUIC uses its own transport-level key update and does not carry the TLS KeyUpdate message.

  The directional key transition can be viewed as two coordinated paths:

  ```text
  Sender                                      Receiver
    |                                           |
    | KeyUpdate (under current write keys)      |
    |------------------------------------------>|
    |                                           | Authenticate using
    |                                           | current read keys
    |                                           | Derive next read secret
    |                                           | Install next read keys
    |                                           |
    | Derive next write secret                  |
    | Install next write keys                   |
    |                                           |
    |             If update_requested:          |
    |<------------------------------------------|
    |        peer's KeyUpdate response          |
  ```

  The sender and receiver update different traffic directions: the sender advances its write keys, while the receiver advances its read keys. A requested response is coordinated through session state; the diagram abstracts away the exact scheduling and record-processing steps.

- **PSK, tickets, and early data:** ClientHello and ServerHello extensions carry the offer/selection data, while binder calculation, ticket eligibility, transcript handling, selected-identity validation, and early-data state span handshake, protection, and session logic. These are examples of cross-layer behavior, not properties of the extension parser alone.

- **Authentication and signature negotiation:** signature-algorithm offers, certificate selection, CertificateRequest policy, and CertificateVerify processing involve extension values, handshake messages, and protection/session negotiation state. The relevant offer context depends on whether the algorithms came from ClientHello or CertificateRequest. For TLS 1.3 server authentication, the advisor walks the peer's ClientHello `signature_algorithms` order, selects a compatible registered key and matching leaf certificate, and pins that identity to the Session. Certificate and CertificateVerify reuse the same key/certificate/scheme tuple; this is distinct from supported-group and cipher-suite selection.

- **Transport-specific boundaries:** TLS records, DTLS fragmentation/publication, and QUIC CRYPTO frames carry handshake data differently. TLS 1.3 protection state can feed QUIC packet protection, but QUIC does not use the TLS record layer and does not reuse the TLS KeyUpdate message.

  ```text
  TLS over stream              DTLS                    QUIC
  ----------------             ----------------        ----------------
  Handshake bytes              Handshake messages      TLS handshake bytes
       |                            |                       |
  TLS records                  Fragmentation            CRYPTO frames
       |                       and DTLS records               |
  Stream transport                  |                   QUIC packets
                                    |                       |
                              Datagram transport       QUIC packet protection
  ```

  This is a boundary comparison, not a complete packet-processing sequence. In particular, QUIC carries TLS handshake bytes but owns packet protection and its key-update procedure.

These examples describe the architecture and implementation paths present in this source base. They do not imply complete support for every optional behavior in the referenced RFCs or every algorithm available in external cryptographic providers.

### Version eligibility and handshake-state validation

The message model recognizes protocol identifiers and decodes message fields, but recognition and decoding do not establish negotiation eligibility or message-order validity. The protection context enforces the TLS-specification 1.2 floor for TLS, DTLS, and TLS-based QUIC selection; the advisor maps DTLS wire versions to their TLS specification level rather than comparing the reversed DTLS wire values numerically. The handshake path then validates the selected ServerHello version, sender direction, and current protocol stage.

~~~text
identifier / typed message
          |
          v
advisor recognition
          |
          v
support flag + transport family + TLS-spec floor
          |
          v
negotiated version / suite / group
          |
          v
handshake direction + message-order checks
          |
          v
transcript and session-state transition
~~~

A well-formed message can still be rejected when it is sent by the wrong role, appears before its prerequisite, or selects a deprecated version. Keep the message object's wire-decoding responsibility separate from the session/handshake state machine that accepts or rejects it.

### Imported PSK and credential provenance

The PSK extension carries identities and binders, but the credential class determines the derivation semantics: resumption tickets use res binder, ordinary external PSKs use ext binder, and RFC 9258 imported PSKs use imp binder. Imported identities carry application-provided context and target-protocol/KDF metadata; the resulting IPSK is selected using the target hash. The current imported-PSK runtime is TLS 1.3 / DTLS 1.3 only and is not enabled for QUIC merely because QUIC uses TLS 1.3 handshake bytes.

## 5. Relationships
- [Record layer](record/README.md) — record header, content and framing boundary.
- [Handshake messages](handshake/README.md) — message types and structured fields.
- [Extensions](extension/README.md) — typed extension payloads and negotiation parameters.
- [TLS advisor](../advisor/README.md) — type/hint metadata.
- [TLS protection](../protection/README.md) — transcript hashing, key schedule and record protection.
- [TLS session support](../session/README.md) — handshake state and protocol lifecycle.
- [QUIC integration](../quic/README.md) — CRYPTO-frame transport of TLS handshake bytes.

## 6. References
- [RFC 5246 — TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246)
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
