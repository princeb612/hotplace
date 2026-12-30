## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1164                    │
│ Source base : Revision 1164                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# TLS handshake messages

## 1. Role

The handshake layer represents typed TLS/DTLS negotiation messages and their structured fields. It does not own the complete connection state machine: the session/composer path decides which message to construct or expect, while the protection path manages transcript checkpoints, key derivation, and protected traffic.

The same TLS handshake-message model is reused for QUIC. The source bytes arrive through QUIC CRYPTO data rather than ordinary TLS records; QUIC stream offsets, packet framing, and packet protection remain separate concerns.

This is the in-tree handshake-message implementation used by the Trial composer and the TLS 1.3 handshake integration for QUIC. The OpenSSL adapter delegates TLS/DTLS handshake processing to OpenSSL and does not drive this message model as its handshake engine. See [backend selection](../../../basic/README.md) for the sibling adapter paths.

## 2. Data Model

### Message object

`tls_handshake` holds the message type, session association, body size, parsed header range, total size, extension collection, and flags. Its interface separates `read()`/`write()` from the overridable header/body methods. Type-specific subclasses supply message-specific field encoding and decoding.

For DTLS, the same object also has message-sequence and fragment metadata: sequence number, fragment offset, fragment length, and reassembled size. These fields describe the DTLS handshake-fragment representation; they do not turn a fragment into a different logical handshake type.

```text
tls_handshake
  ├─ message type / body length / session association
  ├─ type-specific fields
  ├─ extension collection (when defined)
  └─ DTLS-only fragment metadata
       ├─ handshake sequence
       ├─ fragment offset
       └─ fragment length / reassembled size
```

The object retains a `tls_session*` association, and the public API exposes reference-count operations. It owns the typed message state rather than acting only as a passive view into an input buffer.

### Important data boundaries

- **Typed fields:** values decoded by a concrete handshake subclass; consumed by negotiation/session logic or written back to bytes.
- **Serialized handshake bytes:** the handshake header and body emitted by the handshake writer; these bytes can feed TLS records, DTLS fragmentation/publication, or QUIC CRYPTO frames.
- **Transcript input:** protocol-selected handshake bytes processed by the protection/session path. Record headers and arbitrary transport bytes are not interchangeable with transcript input.
- **DTLS fragment metadata:** message sequence and byte-range coordinates used when a logical message is fragmented/reassembled.

## 3. Behavior Model

### Message object lifecycle

```text
RECEIVE                                      SEND
wire byte range                              typed fields + extensions
      |                                               |
      v                                               v
tls_handshake::read()                       tls_handshake::write()
      |                                               |
read header / body                           write body / header
      |                                               |
typed message fields                         serialized handshake bytes
      |                                               |
pre/post-processing hooks                    selected output boundary
      |                                      /          |          \
      v                                  TLS record  DTLS publish  QUIC CRYPTO
session / transcript / key state
      |
DTLS adds fragment/reassembly metadata
QUIC supplies handshake bytes from CRYPTO data
```

Parsing or serializing a message is not the same as completing a handshake transition. The surrounding session path decides when to validate the message, update transcript state, change directional status, and schedule follow-up work.

### Parse path

1. The caller provides a byte range, direction, session, and mutable position to `tls_handshake::read(session, dir, stream, size, pos)`.
2. The handshake type is used to construct the appropriate concrete message representation; the selected object reads its header and declared body.
3. Header and body parsing proceed through the base read path and overridable `do_read_header()` / `do_read_body()` methods. Message-specific readers decode their own fields and nested extensions where present.
4. Pre/post-processing hooks perform operation-specific checks and state work. Depending on the message, this can include message-order validation, transcript processing, key-schedule work, and session-state updates.
5. The parsed object is returned to the caller. Parsing alone is not equivalent to completing the protocol transition: the caller/session still owns sequencing, negotiation decisions, and protection-state changes.

The mutable position is significant: a handshake parser operates on a byte range that may contain subsequent protocol data, rather than assuming that one input buffer equals exactly one message.

### Write path

1. The caller constructs a concrete handshake object and fills its typed fields and extension collection.
2. The base write path invokes message-specific body serialization and writes the handshake header using the resulting body size.
3. Operation-specific hooks validate the outgoing message and may update state or transcript data where required.
4. The resulting handshake bytes are handed to the selected transport path: ordinary TLS record construction, DTLS fragment/record publication, or QUIC CRYPTO-frame integration.

The handshake writer itself does not send bytes over a socket or assemble a QUIC packet.

### Handshake state is separate from message representation

The implementation uses the message object to encode/decode a protocol unit, while the session and protection layers coordinate whether that unit is valid at the current point in the connection. The following is a conceptual TLS 1.3 full-handshake sequence; optional CertificateRequest and client-authentication messages are shown as conditional steps.

```text
Client                                      Server
  |                                           |
  | ClientHello                               |
  |------------------------------------------>|
  |                         ServerHello       |
  |                         EncryptedExtensions
  |                         [CertificateRequest]
  |                         [Certificate]
  |                         [CertificateVerify]
  |                         Finished           |
  |<------------------------------------------|
  |                                           |
  | [Certificate]                             |
  | [CertificateVerify]                       |
  | Finished                                  |
  |------------------------------------------>|
  |                                           |
  |          Application traffic              |
```

For a PSK-authenticated handshake, the certificate-authentication messages can be absent. The Finished checks therefore depend on the negotiated authentication path rather than imposing one fixed sequence on every TLS 1.3 handshake.

### Protocol and transport boundaries

- TLS 1.2 and TLS 1.3 use different handshake sequences and protection transitions; a shared message type model does not imply one shared state machine.
- A record boundary need not equal a handshake-message boundary.
- DTLS adds message fragmentation, sequence, and reassembly concerns.
- QUIC carries TLS handshake bytes in CRYPTO frames and uses QUIC packet-number spaces and packet protection; it does not use TLS records.

## 4. Cross-message protocol behavior

The following behaviors changed or became more explicit in the source after the earlier documentation baseline. They are grouped here by protocol concern rather than by individual C++ class.

### Direction, version, and message order are independent gates

A handshake message has at least three separate validity questions: is its encoding well-formed, is it legal for this protocol/transport version, and is it legal from this sender at this point in the handshake? The message-specific parser answers the first question; role/direction and state-prerequisite checks answer the others before the message is allowed to advance session state.

~~~text
decode message fields
       |
       v
selected version / transport family valid?
       |
       v
message legal from this sender?
       |
       v
required prior handshake state present?
       |
       +---- no ----> protocol alert + handshake failure/reset
       |
      yes
       |
       v
transcript update / message post-processing / next state
~~~

The implementation has focused guards for messages that arrive before ServerHello, client-only messages received from the server, TLS 1.2 full versus abbreviated server-flight ordering, DTLS 1.2 HelloVerifyRequest and CertificateRequest boundaries, TLS 1.3 EncryptedExtensions and CertificateVerify prerequisites, and premature/duplicate Finished. The local write path also rejects invalid message direction/order where a message can be constructed locally; this prevents invalid output from bypassing the same protocol-state rules.

Version selection is a separate gate. TLS and DTLS 1.0/1.1 identifiers remain recognizable metadata but are not eligible for ordinary negotiation. The selector enforces a TLS-specification 1.2 floor, and the client rejects a deprecated selected ServerHello version with fatal protocol_version, including the legacy-version fallback when supported_versions is absent. For an incoming TLS ClientHello that includes `supported_versions`, the server requires `legacy_version` to be exactly `0x0303`, even when the extension offers TLS 1.2 or TLS 1.3. When the extension is absent, the server still rejects legacy values `0x0301` and `0x0302` with fatal `protocol_version`; absence of the extension does not restore TLS 1.0/1.1 compatibility. This handshake-field check is independent of the record-layer version: a TLS ClientHello record may carry any `0x03xx` legacy record version. The same TLS Hello rule applies when TLS 1.3 handshake bytes are carried by QUIC; DTLS retains its distinct version encoding.

### TLS 1.3 server signing identity and Certificate chain

Certificate and CertificateVerify do not independently search the configured credential set. The server selects a private key using the peer's ClientHello signature_algorithms order, finds the matching registered leaf certificate, builds an issuer-verified chain, applies the certificate-signature policy, and pins the complete identity to tls_session.

```text
ClientHello signature offers
             |
             v
 tls_advisor selects key + leaf
             |
             v
 build leaf -> intermediate(s) -> verified root
             |
             v
 apply certificate-signature list / fallback
             |
             v
       tls_session pins identity
              |                 |
              v                 v
         Certificate     CertificateVerify
        leaf + ordered    same leaf key/scheme
         intermediates
```

The Certificate writer serializes the leaf followed by its ordered intermediates. A verified self-signed root is omitted; the per-certificate extensions are attached to the leaf entry. Missing or ambiguous issuer paths and invalid issuer signatures prevent server identity selection. CertificateVerify reuses the pinned leaf private key and selected scheme; it does not perform a second credential search.

The certificate test dispatcher invokes test_tls13_server_identity_selects_registered_credential_variants() and test_tls13_server_certificate_chain_selection_and_policy() in testcase_gpt_certificate_verify.cpp. The chain case creates a root/intermediate/leaf fixture and checks ordered serialization, missing and wrong-key issuer rejection, and ambiguous issuer rejection.


### TLS 1.3 PSK, HelloRetryRequest, and early-data boundaries

The PSK handshake path has state that cannot be inferred from the extension object alone:

- ClientHello with `pre_shared_key` must also carry `psk_key_exchange_modes`. The client binder is generated after the full ClientHello has been serialized, using each offered ticket's original cipher-suite hash and the appropriate transcript prefix.
- A server's ServerHello PSK selection must reference an identity present in the latest ClientHello, use a compatible TLS 1.3 cipher-suite hash, and satisfy the offered PSK key-exchange mode/key_share combination. HelloRetryRequest cannot contain a PSK selection.
- After HRR, ClientHello2 remains in the HRR transcript flow. It can carry a PSK offer with a newly computed binder, but it must not repeat the `early_data` extension.
- The server's EncryptedExtensions `early_data` extension is the acceptance signal. The implementation checks that the client offered early data, the selected PSK identity is zero, and the ticket's version, cipher suite, ALPN, and early-data allowance match before recording acceptance.
- If the server declines the offered PSK and selects a full handshake, provisional resumption/early-data state must not leak into the full-handshake key schedule.

```text
ClientHello 1
  |-- PSK identities + binder
  |-- psk_key_exchange_modes
  |-- [early_data]
  |
  +---- ServerHello --------------------> PSK selected
  |          or
  +---- HelloRetryRequest
                |
                v
          ClientHello 2
            |-- updated transcript binder
            |-- no early_data extension
                |
                v
          ServerHello
                |
                v
          EncryptedExtensions
            |-- early_data present: accepted
            |-- absent: not accepted
```

The source-level coverage is split across `testcase_gpt_psk.cpp`, `testcase_gpt_psk_offer.cpp`, and `testcase_gpt_early_data.cpp`. These exercise ticket-PSK derivation, binder generation/validation, selected-identity bounds, ticket-age handling, HRR restrictions, and early-data offer/accept/reject cases. The cases are focused implementation tests, not proof of complete TLS 1.3 conformance.

### Cookie extension and Cookie-only HRR

The TLS 1.3 Cookie extension is retry state, not a general-purpose ClientHello field. The server may place it in HelloRetryRequest, and the client must echo the exact opaque value in ClientHello2. The retry can also include a `key_share` selection; if it does, the client replaces its share list with the selected group. If Cookie is the only retry extension, the client keeps the ClientHello1 key-share groups and key material unchanged.

```text
ClientHello1
    |
    v
HelloRetryRequest
    |-- supported_versions
    |-- cookie
    |-- [key_share selected_group]
    |
    +-- key_share present: replace the share list with selected_group
    |
    +-- Cookie only: preserve the original key_share bytes
    |
    v
ClientHello2
    |-- exact Cookie echo
    |-- updated transcript / PSK binder when applicable
    |
    v
final ServerHello
    |
    v
retire HRR Cookie state
```

State ownership is split across the extension and handshake layers:

- `tls_extension_cookie` parses/serializes the uint16-length-prefixed opaque value and rejects invalid message placement or malformed vectors.
- `tls_secret_t::tls13_hrr_cookie` retains the value received from or sent in HRR. `tls_handshake_client_hello` automatically adds it to ClientHello2 and rejects a missing or changed value when composing a stateful retry.
- The server checks ClientHello2 against the Cookie sent in HRR. The value is cleared after the final ServerHello and before a new independent initial ClientHello.
- Cookie generation, integrity protection, peer-address binding, and application-specific validation remain the server application's responsibility. The in-tree session path validates the echo but does not generate or authenticate stateless Cookie tokens.

Focused source tests include `test_hrr_psk_decline_uses_full_handshake_schedule()` for Cookie with key-share HRR, `test_cookie_only_hrr_preserves_original_key_share()` for Cookie-only HRR, and validation cases for missing, modified, misplaced, and empty Cookie vectors. These are source-level test definitions; this documentation update does not claim that they were built or executed.

### Post-handshake authentication (PHA)

TLS 1.3 post-handshake authentication reuses CertificateRequest, Certificate, CertificateVerify, and Finished after the main handshake has completed. It is not a second initial handshake: it operates in the existing application traffic epoch and has its own request context and response lifecycle.

```text
Server                                      Client
  |                                           |
  | CertificateRequest (post-handshake)       |
  |------------------------------------------>|
  |                                           |
  | Certificate                               |
  | [CertificateVerify]                       |
  | Finished                                  |
  |<------------------------------------------|
  |                                           |
  | Verify response and retire request        |
  |                                           |
```

The implementation distinguishes the main-handshake CertificateRequest from PHA requests, tracks request contexts, and checks the authentication policy against the negotiated PSK type. Ticket-resumption PSKs and external PSKs do not have identical CertificateRequest/PHA rules; external-PSK certificate authentication is conditional on the negotiated profile. PHA Finished processing is also distinct from the initial client Finished: it authenticates the PHA transcript and must not reset the initial handshake's application record sequence or Finished status.

### KeyUpdate

KeyUpdate is a TLS 1.3 post-handshake message. It changes traffic secrets for one direction at a time and is not part of the handshake transcript. The sender advances its write traffic keys; the peer advances its corresponding read traffic keys after authenticating the message.

```text
Sender                                      Receiver
  |                                           |
  | KeyUpdate (current write keys)            |
  |------------------------------------------>|
  |                                           | Authenticate with current
  |                                           | read keys; derive next secret
  |                                           | install next read keys
  |                                           |
  | Derive next write secret                  |
  | install next write keys                   |
  |                                           |
  |       [response KeyUpdate, if requested]  |
  |<------------------------------------------|
```

The implementation requires the sender's Finished to have completed, validates the request value, tracks outstanding requested updates and response work, and applies the sender-side generation limit. It also enforces the message's record-boundary requirement. This KeyUpdate lifecycle is implemented for TLS over streams; DTLS requires ACK-gated epoch transitions and old-epoch key retention, while QUIC uses its own transport-level key update and must not carry the TLS KeyUpdate message.

### Finished and handshake completion

Finished is not just another parsed message: it authenticates the transcript and is a key point for advancing handshake state. The required preceding messages differ by protocol version and authentication mode.

- In TLS 1.3, a certificate-authenticated server flight requires the relevant certificate verification before server Finished. A PSK-authenticated flight can omit the certificate messages.
- If a main-handshake CertificateRequest was sent, the client-authentication response affects the prerequisites for the server's completion checks.
- In TLS 1.2, full and abbreviated ticket-resumption handshakes have different Finished ordering. The implementation handles the abbreviated order separately.
- For PHA, the client Finished is validated against the PHA transcript context and does not replace the initial handshake's Finished state.

After the main-handshake TLS 1.3 Server Finished succeeds, the implementation clears the ephemeral ClientHello/ServerHello key-share key pairs, the derived shared secret, and the selected group list. The handshake and application traffic secrets derived from that exchange remain available. PHA Finished follows its own response-completion path and does not trigger this main-handshake key-share cleanup.

### NewSessionTicket and resumption state

NewSessionTicket has version-specific behavior and timing:

- TLS 1.3 NewSessionTicket is post-handshake and is excluded from the main-handshake transcript. The implementation checks when a ticket may be received, including the main-handshake CertificateRequest case and the stricter completion boundary for non-stream transports such as QUIC.
- TLS 1.2 RFC 5077 tickets use the legacy ticket representation and transcript position. Resumption state is staged from the completed ticket and the TLS 1.2 master secret; it is not treated as a TLS 1.3 resumption PSK.
- TLS 1.3 ticket issuance also considers whether the client advertised a usable PSK key-exchange mode.

These distinctions matter when studying ticket storage: the handshake message carries ticket data, but eligibility, secret derivation, transcript rules, and persistence are coordinated with protection and session state.

### TLS 1.2 abbreviated-handshake and ClientHello validation

The shared handshake reader also applies additional flow checks outside TLS 1.3:

- In a resumed TLS 1.2 abbreviated handshake, messages that belong only to a full handshake are rejected after the ServerHello.
- ClientHello processing checks the encoded extension structure and duplicate extension types before relying on extension offers.
- ServerHello validation checks that the selected cipher suite was offered, while preserving the special legacy-fixture path where no ClientHello offer was observed.
- TLS 1.3 downgrade-sentinel checks are applied when the ClientHello indicates support for modern version negotiation.

These checks are protocol-flow validation around the typed message model, not merely field serialization rules.

## 5. Real-code example: one handshake object, several output boundaries

The TLS server integration in `test/applet/tlsserver/run_server.cpp` selects a backend and starts a session; handshake objects are processed beneath its `consumer_routine`. To study an isolated handshake/record relationship, compare the captured-record assertions in `test/testcase/tls/testcase_tls12_aead.cpp` with the message lifecycle diagram.

```text
typed handshake message
  -> tls_handshake::write()
  -> TLS: TLS record publisher
     DTLS: DTLS record arrangement/publication
     QUIC: CRYPTO frame and QUIC packet path
```

The same handshake semantics do not imply the same transport encoding. The applet shows the live caller boundary; the focused testcase is for cryptographic record behavior, not a complete handshake transcript.

### ServerHello selected-version validation

When a client reads ServerHello, the selected version comes from the `supported_versions` extension when present; otherwise the legacy version field supplies the selection (the normal TLS 1.2 path). Before the later offered-version consistency checks, the reader classifies the selected value by transport family and its advisor-mapped specification level.

For TLS/QUIC and DTLS separately, a selected version below TLS specification level 1.2 queues a fatal `protocol_version` alert, resets session status, and returns `handshake_failure`. DTLS is checked through the mapped `spec` field, not by numeric comparison of the DTLS wire value. This makes the deprecated-version rejection apply to both the extension-based selection and the legacy ServerHello fallback.

```text
ServerHello selected version
          |
          v
supported_versions present?
   yes -> extension value
   no  -> legacy_version
          |
          v
classify TLS vs DTLS; map to TLS spec
          |
          v
spec < 1.2 ? ---- yes ---> fatal protocol_version
          |
          no
          v
continue offered-version / parameter checks
```

## 6. Relationships
- Parent module: [TLS implementation](../../README.md).
- [TLS records](../record/README.md) — record framing and content dispatch.
- [Extensions](../extension/README.md) — nested typed extension payloads.
- [TLS protection](../../protection/README.md) — transcript processing, Finished verification, and key derivation.
- [TLS protection/session flow](../../tls-protection-and-session.md) — source-level ordering of Finished verification, transcript update, key derivation, and deferred session-state work.
- [TLS session support](../../session/README.md) — session lifecycle and handshake status.
- [Trial TLS composer](../../../basic/trial/trial-socket-composer.md) — source example for constructing and publishing handshake flights.
- [QUIC](../../quic/README.md) — TLS handshake bytes carried by CRYPTO frames.

## 7. References
- [RFC 5246 — TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246)
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 9147 — DTLS 1.3](https://www.rfc-editor.org/rfc/rfc9147)
- [RFC 9846 — TLS 1.3 KeyUpdate and post-handshake behavior](https://www.rfc-editor.org/rfc/rfc9846)
- [RFC 9973 — External PSK certificate authentication profile](https://www.rfc-editor.org/rfc/rfc9973)
