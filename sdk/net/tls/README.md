## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1156                    │
│ Documented with GPT-6                        │
│ Source base : Revision 1156                  │
│ Documentation scope: protocol layers         │
└──────────────────────────────────────────────┘
```
# TLS, DTLS, and QUIC

## 1. Role

`sdk/net/tls` contains hotplace's TLS, DTLS, and QUIC-related protocol machinery. It includes TLS records, handshake messages and extensions, session/protection state, DTLS record fragmentation and arrangement, and QUIC packets/frames with TLS 1.3 handshake integration.

This directory is not just a collection of RFC notes. The implementation represents protocol messages and state, serializes or parses their wire forms, and coordinates security/session operations. Keep protocol requirements from the RFCs distinct from the exact subset and behavior implemented by hotplace.

## 2. Data Model

The directory is best understood as three connected kinds of state: protocol-message objects, connection/session state, and cryptographic state. This map is conceptual; a QUIC connection does not pass through the TLS record layer.

~~~text
Logical message objects
  tls_handshake(s)
    ├─ message-specific fields
    └─ tls_extensions -> typed extension values

Transport/wire objects
  TLS  -> tls_record(s)
  DTLS -> DTLS records + epoch/record-sequence state
  QUIC -> packets / frames + packet-number-space state

tls_session
  ├─ aggregate status + per-direction session_info
  ├─ tls_protection
  │    ├─ negotiated version / cipher suite
  │    ├─ negotiation context
  │    ├─ transcript hash
  │    └─ derived secrets / key material
  └─ transport helpers
       ├─ TLS composer
       ├─ DTLS record publisher / arranger
       └─ QUIC session / packet publisher

tls_advisor -> protocol metadata
crypto_advisor -> primitive-level metadata
~~~

### Protocol object inventory

The following tree is a quick inventory of representative protocol objects and message families implemented in this directory. It is a navigation aid, not an exhaustive list of every RFC-defined message or a claim that every feature is fully supported.

```text
TLS / DTLS
  tls_session
    ├─ tls_protection
    ├─ tls_record
    │    ├─ alert / application_data / change_cipher_spec
    │    ├─ handshake
    │    └─ record collections and builders
    ├─ tls_handshake
    │    ├─ ClientHello / ServerHello / Finished
    │    ├─ Certificate / CertificateVerify
    │    ├─ key exchange and session-ticket messages
    │    └─ handshake collections and builders
    └─ tls_extension
         ├─ key_share / pre_shared_key / supported_versions
         ├─ signature_algorithms / supported_groups
         ├─ SNI / ALPN / status_request
         └─ extension collections and builders

QUIC
  quic_packet
    ├─ Initial / Handshake / 0-RTT / 1-RTT
    ├─ Retry / Version Negotiation
    └─ packet builder
  quic_frame
    ├─ ACK / CRYPTO / PADDING / PING
    ├─ stream-control and connection-close frames
    └─ frame collections and builders
```

The TLS/DTLS tree groups session-associated record, handshake, and extension representations. QUIC is shown separately because it protects packets and carries TLS handshake bytes in CRYPTO frames rather than passing through the TLS record layer.

### Principal state and data ownership

- **Negotiation context:** offered and selected cipher suites, signature schemes, supported groups and versions, EC point formats, and key-share groups. CertificateRequest has its own signature-scheme offer state, separate from the ClientHello `signature_algorithms` offer. The `protection_context` represents negotiation parameters; it is not the cryptographic key store.
- **PSK credentials and offers:** `tls_session` holds separate stores for raw external PSKs, RFC 9258 imported PSKs, and TLS 1.2/1.3 resumption tickets. Their identities and metadata remain distinct; the offered-identity snapshot records the actual ClientHello order and credential kind used to interpret ServerHello `selected_identity`. Trial server sockets can share the resumption-ticket stores across accepted Sessions, while external and imported PSK stores remain independently provisioned unless explicitly replaced.
- **Transcript state:** protocol-defined handshake input and its digest/checkpoints. This state is distinct from transport bytes, record headers, and the serialized message objects that supplied the handshake input.
- **Server signing identity:** TLS 1.3 pins a per-session signature scheme, private key, and matching leaf certificate selected from the peer's `signature_algorithms` offer. The same identity is used for the server Certificate and CertificateVerify messages and is cleared when the session handshake state is reset.
- **Protection material:** master secret and key-block fields for TLS 1.2; staged secrets and directional traffic key/IV material for TLS 1.3; QUIC Initial and TLS-derived QUIC key/IV/header-protection material. These are different state classes with different derivation inputs.
- **Independent sequence state:** TLS record sequence numbers, DTLS epoch/record-sequence pairs, and QUIC packet numbers grouped by packet-number space. They are not one shared connection counter.
- **Pending output:** DTLS record fragments and QUIC queued handshake/frame/stream content are intermediate representations owned by their publication paths, not yet serialized wire units.

The objects above are related through the session/protection boundary, but they are not interchangeable. Session state tracks handshake progress and directional status; protection state retains negotiation, transcript, and key-schedule data; transport helpers maintain the record/packet-specific state required by their wire format.

## 3. Behavior Model

### Quick architecture map

Read this map top-down to locate a responsibility before opening the detailed sections.

```text
                  TLS / DTLS / QUIC session
                             |
              +--------------+--------------+
              |                             |
       handshake messages              negotiated state
       + extensions                   version / suite / group
              |                             |
              +-------------+---------------+
                            |
                    tls_protection
              transcript / key schedule
                /            |            \
               /             |             \
        TLS 1.2 keys    TLS 1.3 secrets    QUIC Initial
        + key block     + traffic keys    salt + DCID
               \             |             /
                \            |            /
                 +-----------+-----------+
                             |
                 +-----------+-----------+
                 |           |           |
              TLS record  DTLS record  QUIC packet
              sequence    epoch + seq  packet number
              AEAD/CBC    datagram     AEAD + HP
                 |           |           |
                TCP          UDP         UDP
```

**Boundary to remember:** TLS and DTLS use record protection; QUIC uses packet protection. TLS handshake bytes enter QUIC through CRYPTO frames, not through TLS records. The three sequence-number domains are independent.


### State and data transformation overview

```text
handshake message / extension objects
        |
        v
negotiation context -----> selected version / suite / group
        |                               |
        v                               v
handshake transcript ----------> key schedule / traffic secrets
                                        |
                    +-------------------+------------------+
                    |                   |                  |
                    v                   v                  v
              TLS record state   DTLS epoch/sequence   QUIC packet space
                    |                   |                  |
                    v                   v                  v
              record protection   fragment/arrange     packet + frame
                    |                   |                  |
                    v                   v                  v
                 TCP bytes          UDP datagrams       UDP datagrams
```

This flow describes data dependencies, not a single shared wire format. TLS and DTLS protect records; QUIC protects packets, and carries TLS handshake bytes in CRYPTO frames rather than TLS records.

### Negotiation to protected traffic

1. **Build or parse message objects.** Record classes frame content; handshake classes encode/decode typed messages; extension classes hold typed extension payloads. A message collection can contain multiple handshakes, and record framing is distinct from the handshake message header.
2. **Resolve identifiers.** Handshake/session code reads cipher-suite, extension, group, signature-scheme, version, or QUIC identifiers. tls_advisor returns metadata from its resource tables; crypto_advisor supplies lower-level algorithm/key metadata. A known hint is not proof that the full algorithm path is usable in every build.
3. **Negotiate and retain state.** `protection_context` collects offered parameters and chooses a compatible version/cipher suite/group according to the session negotiation path. TLS and DTLS version selection is limited to TLS specification level 1.2 or later, including when a caller supplies an explicit lower range. DTLS wire versions are classified through advisor metadata rather than numeric wire-value ordering. CertificateRequest signature schemes are retained independently from the initial ClientHello offer so the client CertificateVerify can be selected against the request that elicited it. For TLS 1.3 server authentication, the server walks the peer's offered schemes in order, finds a compatible registered private key and matching leaf certificate, then pins that identity for both Certificate and CertificateVerify. The negotiated result is retained by `tls_protection` and session state; message objects alone do not represent handshake progress. See the [version-hint table](advisor/README.md) and [protection-context selection](protection/README.md).
4. **Advance transcript and derive material.** As the handshake advances, protocol-defined handshake bytes feed the transcript hash. TLS 1.2 calculation paths derive the master secret/key block; TLS 1.3 paths derive stage-specific secrets and traffic key/IV values. PSK binders use the hash associated with the PSK and distinguish the `ext binder` label for external PSKs from `res binder` for resumption PSKs. HelloRetryRequest and PSK/early-data branches change which transcript checkpoint and derivation inputs apply.
5. **Protect the correct wire unit.** TLS/DTLS record paths construct the appropriate record context and encrypt/authenticate content. QUIC Initial protection derives from its version-specific salt and destination connection ID, while Handshake/Application protection uses TLS-derived secrets; packet-number-space-specific AEAD and header protection are applied to QUIC packets. After the main-handshake TLS 1.3 Server Finished, the ephemeral key-share key pairs, shared secret, and selected key-share group list are cleared; derived traffic protection material remains. The cryptographic material is shared by purpose, not by wire format.
6. **Adapt to transport boundaries.** DTLS publication fragments oversized handshake bodies and segments records for datagram output; the receive arranger validates datagram records and buffers them by peer and epoch/sequence until the next expected record is available. QUIC publication maps TLS handshakes to CRYPTO frames and application/HTTP/3/QPACK content to STREAM frames, then packs frames into packets within a payload target.
7. **Return output to the caller.** Publisher callbacks or output containers receive serialized protocol units. Socket transmission, retransmission/loss recovery, and full peer interoperability are separate responsibilities and should not be inferred merely from a successful serialization path.

### RFC 9325 §4.5 ECDH group floor — focused Revision 1164 update

Curves below 224 bits must not be used for ECDH. The Trial TLS/DTLS path disables the registered 160-, 163-, 192-, and 193-bit ECDHE groups at the TLS group resource table, which feeds default `supported_groups` offers, explicit local group configuration, and server group selection. TLS 1.3/DTLS 1.3 key-share generation and peer-selected ServerHello/HelloRetryRequest groups are checked against the same boundary. The separate OpenSSL socket adapter does not use the Trial group policy, so its checked `openssl_tls_context::set_group_list_checked()` path independently rejects registered sub-224-bit ECDHE names and curve aliases before calling `SSL_CTX_set1_groups_list()`. This is a policy floor, not a promise that every permitted curve is implemented by every OpenSSL build: the adapter does not reject a 224-bit curve, but OpenSSL may still reject it when that backend does not provide the group. Finite-field FFDHE and unrelated PQC groups are not subject to this ECDH floor.

- Focused source checkpoint: `78a36fd1e6b2ed4721f21354830416f55d2cece5` (Revision 1164).
- The document's broader source baseline remains Revision 1156; this is a focused update, not a full re-audit of every section.

### Handshake ordering and direction are state checks, not decoding side effects

A typed handshake object can be syntactically valid and still be invalid at the current point in a connection. The implementation therefore separates message decoding from protocol-state validation. The handshake path checks the selected version, transport family, sender direction, and current handshake stage before allowing a message to advance transcript or session state. Corresponding guards also apply to locally generated messages; a caller cannot bypass the state machine merely by constructing a message object.

~~~text
wire message / local message construction
                |
                v
       transport + version check
                |
                v
       sender role / direction check
                |
                v
       handshake-stage prerequisites
                |
          +-----+------+
          |            |
        valid        invalid
          |            |
          v            v
 transcript / status   alert + reset/failure
 update
          |
          v
 next handshake action
~~~

The reviewed paths include pre-ServerHello message rejection, TLS 1.2 full/abbreviated-flight ordering, DTLS 1.2 CertificateRequest and HelloVerifyRequest boundaries, TLS 1.3 EncryptedExtensions/CertificateVerify/Finished prerequisites, and duplicate or premature Finished handling. These checks are version- and role-specific; they should not be reduced to one universal handshake sequence.

### TLS 1.3 server identity selection

The server does not choose a TLS 1.3 certificate independently from the key used to sign CertificateVerify. It selects and pins one identity using the peer's ClientHello `signature_algorithms` order:

```text
ClientHello.signature_algorithms (peer preference order)
                    |
                    v
 tls_advisor::select_tls13_server_signature_identity()
                    |
        +-----------+------------+
        |                        |
 session keys             advisor-registered keys
        +-----------+------------+
                    |
                    v
     scheme / key compatibility check
                    |
                    v
       matching leaf certificate
                    |
                    v
      tls_session pinned identity
          |                  |
          v                  v
     Certificate       CertificateVerify
      same leaf          same private key
                         same SignatureScheme
```

The first usable offered scheme wins. A matching leaf certificate must belong to the selected private key. The selected key, certificate, and scheme are retained by that Session, so later credential registration or another Session's selection does not replace the identity already published for the handshake. A session reset clears the pin; configured credentials remain registered. TLS 1.2 follows its separate server-signature selection path.

### Record boundaries and DTLS ordering are separate concerns

TLS stream input can split one record across receives or coalesce several records into one input buffer. The secure receive path retains incomplete suffixes and processes complete records incrementally. DTLS instead starts from datagrams and uses a peer-scoped (epoch, record sequence) reorder pool; it does not turn UDP into a TCP-like byte stream.

~~~text
TLS stream:   receive chunks -> record accumulator -> complete TLS records
DTLS:         UDP datagram -> parse records -> peer/epoch/sequence pool
                                      |
                                      v
                              next expected record
~~~

The DTLS pool is bounded, ignores stale/duplicate records, and still admits the next expected record when the reorder window is full. A missing expected record remains a gap; later records are not delivered out of order. See [DTLS record arrangement](session/dtls_record_arrange.md) for the exact queue behavior and epoch transition.

### Concrete record-protection path from `testcase_tls12_aead.cpp`

The TLS 1.2 AES-128-GCM testcase isolates record protection using captured-session inputs rather than running a complete client/server handshake:

```text
fixed TLS 1.2 cipher suite (0xc02b)
  + client_random + server_random + master_secret
                    |
                    v
protection.calc_keyblock(SHA-256, master_secret, randoms, suite)
                    |
                    +--> compare derived client_write_key / client_write_IV
                    |
                    v
captured TLS record bytes
  -> protection.decrypt(session, from_client, record, sequence=0)
  -> check operation status
```

The testcase compares the derived client key and IV against fixed expected bytes before attempting decryption. The record includes the TLS record header and encrypted payload/tag, and the direction selects the client-side traffic material. This is a focused known-input record-protection test: it does not exercise negotiation, certificate validation, or a full handshake. In the shown code the decrypt result is checked for success, but the resulting plaintext is not compared against an expected byte sequence, so do not describe this particular assertion as a plaintext known-answer check.

### TLS 1.3 external PSKs and certificate-authenticated PSK profiles

`tls_session` owns a `tls_external_psk_store` independently of the TLS 1.3 resumption-ticket store. The external store supports storing, retrieving, finding, and removing entries by identity; its current validation accepts non-empty identities up to 65535 bytes, PSKs of at least 16 bytes, SHA-256 or SHA-384, and either no ALPN value or a length-prefixed ALPN value with a bounded encoded length. Applications can replace the session's external-PSK store. Do not treat these credentials as NewSessionTicket-derived resumption identities.

RFC 9258 imported PSKs form a third credential class. `tls_psk_importer::derive()` accepts an application-provisioned EPSK, caller-supplied context, target protocol, and target KDF, then constructs the serialized `ImportedIdentity` and derives the diversified IPSK. The serialized identity includes the EPSK identity, context, target protocol, and KDF identifier; it is the wire identity sent in ClientHello. The importer accepts TLS 1.3 or DTLS 1.3 and the HKDF-SHA-256 or HKDF-SHA-384 target KDF identifiers. The EPSK hash is used for the importer extraction and identity hash, while the target KDF determines the resulting IPSK length/hash metadata. The caller supplies the context, including the derivation context and channel binding required by RFC 9258; the importer does not invent that context.

```text
application EPSK + context + target protocol/KDF
                  |
                  v
       tls_psk_importer::derive()
                  |
                  v
   ImportedIdentity + diversified IPSK
                  |
                  v
       tls_imported_psk_store
                  |
                  v
 ClientHello identity + "imp binder"
                  |
                  v
 server lookup + binder verification
```

Imported PSKs are stored separately from raw external PSKs and resumption tickets. Their binder uses the TLS 1.3 `imp binder` label; raw external PSKs use `ext binder`, and ticket-backed resumption uses `res binder`. For a ServerHello PSK selection, the implementation validates that `selected_identity` is within the identities actually offered and matches the identity whose binder was verified; it also checks the offered `psk_key_exchange_modes`, the ServerHello key-share presence, and the selected cipher-suite hash before publishing the selected identity to the key schedule. A failed TLS 1.3 ServerHello rolls back provisional PSK/binder state, offered-PSK lists, and early-data state so an unsuccessful selection cannot leak into a later key-schedule attempt.

Identity collisions require credential-aware binder validation. If a non-imported PSK candidate with a wire identity fails its binder, the server securely clears the provisional Early Secret and binder diagnostic values before retrying a matching imported PSK with its own target hash and binder length. The final selected_identity remains the index in the ClientHello wire-order list, regardless of which server-side store supplied the credential.

The implementation also contains a certificate-authenticated external-PSK profile path associated with the `cert_with_extern_psk` (extension type 33) negotiation. The CertificateRequest policy distinguishes this profile from ticket resumption: the main-handshake CertificateRequest is permitted with an external PSK only when the profile was negotiated, while ticket-PSK selection remains excluded from that main-handshake path. Post-handshake authentication has separate policy handling, including the RFC 9846 ticket-resumption case and the RFC 9973 external-PSK case. These are implementation paths, not a claim of blanket support for every optional profile behavior in those RFCs.

### PSK cache eligibility, identity mapping, and HelloRetryRequest

A PSK offer is not simply a list of identities backed by one current session secret. Each cached resumption ticket carries its own identity, PSK, original TLS 1.3 cipher suite/hash, issuance timestamp, lifetime, SNI scope, ALPN scope, and early-data allowance. The identity order on the wire is the order that matters to `selected_identity`.

The client-side ClientHello path checks ticket metadata and lifetime before suite/hash compatibility. It applies the TLS 1.3 seven-day maximum lifetime, checks the ticket's original suite/hash against the offered suites (or the already-selected HRR suite), and checks the identity/binder vector size before composing the offer. SNI and ALPN scope are part of ticket eligibility; the most recently received ticket is not a substitute for the metadata belonging to another cached identity.

On the server, cached-ticket expiration is evaluated from the server's own issuance timestamp and lifetime, independently of whether the current ClientHello still contains that identity. This matters after HRR: ClientHello2 may filter out identities whose hash does not match the fixed retry suite, but an expired cache entry must not remain indefinitely just because it is no longer offered. The server then searches the client's identities in preference order, skips expired or unusable entries, and validates each candidate using its own original suite hash and corresponding binder length. The client-reported obfuscated ticket age is not the authority for server-side ticket expiration.

```text
cached ticket store                         ClientHello
(identity, PSK, suite/hash, age, scope)      identities + binders
        |                                          |
        | server-side expiry sweep                 | preserve wire order
        v                                          v
remove expired cache entries                for each offered identity
                                                   |
                                  +----------------+----------------+
                                  |                                 |
                            matching ticket                  external PSK
                                  |                                 |
                         expiry + suite/hash                 SNI / ALPN / hash
                         + binder-length checks              + suite checks
                                  |                                 |
                                  +---------------+-----------------+
                                                  |
                                                  v
                                      verify matching binder
                                                  |
                                                  v
                               ServerHello selected_identity = wire index
                                                  |
                                                  v
                               client validates index/mode/hash/key_share
```

After HRR, the selected cipher suite is fixed. ClientHello2 must preserve the original ClientHello1 PSK identity provenance and may not introduce a new PSK merely because a mutable cache now contains one. A PSK whose hash differs from the retry suite cannot be selected, even if its binder would be valid under its original hash. The server's `selected_identity` indexes the identities actually emitted in the latest ClientHello—not a cache-array index—and the selected identity is not committed to the key schedule until the mode, key_share, hash, and binder checks succeed.

The TLS 1.3 Cookie extension (type `0x002c`) is a separate HRR retry mechanism. The client echoes the exact opaque Cookie in ClientHello2. The SDK supports both Cookie combined with a key-share retry and Cookie-only HRR; in the latter case the original ClientHello1 key_share material is preserved. The stateful Session path checks the echoed value against the Cookie sent in HRR. Cookie-token generation, integrity protection, and application-specific validation remain the server application's responsibility. See the [extension model](tls/extension/README.md) and [handshake flow](tls/handshake/README.md).

Early data adds stricter conditions on top of resumption eligibility: only identity zero can be selected for 0-RTT; the ticket must carry a nonzero allowance; ticket age must be within the implementation's tolerance; and the version, cipher suite, and negotiated ALPN must match. A ticket can remain valid for 1-RTT resumption even when it is not eligible for early data.

### TLS 1.3 negotiation and post-handshake source evidence

The current source has focused PSK-resumption and early-data test groups in addition to the TLS 1.2 record-protection example above. Dedicated non-GPT RFC 9258 coverage is registered in `testcase_rfc.cpp` through `test_rfc9258_imported_psk_derivation()`, `test_rfc9258_imported_psk_binder()`, `test_rfc9258_imported_psk_clienthello()`, `test_rfc9258_imported_psk_hrr_order()`, `test_rfc9258_clienthello_write_rollback()`, and `test_rfc9258_imported_psk_store()`. These cover importer known-answer and rejection cases, TLS/DTLS binder labels, ClientHello offer and server binder validation including identity-collision fallback, HRR hash filtering/order retention, rollback of provisional PSK/binder secrets and selection metadata after local ClientHello write failures, and store/session ownership and validation. This is source-level coverage; it does not claim that the test executable was run during this documentation review:

- `testcase_gpt_psk.cpp` covers server-issued ticket PSK derivation, restoration of per-ticket records, binder generation/validation, selection of a later offered identity, ticket-nonce PSK derivation, and selected early-data discard behavior.
- `testcase_gpt_psk_offer.cpp` covers ticket-age eligibility, expired-ticket full-handshake fallback, ServerHello `selected_identity` encoding/range checks, PSK mode/key_share compatibility, selected-suite hash compatibility, and the prohibition on PSK selection in HRR.
- `testcase_gpt_early_data.cpp` covers EndOfEarlyData prerequisites, early-data offer/accept/reject conditions, identity-zero selection, ticket permission and negotiated ALPN/version checks, HRR filtering, duplicate/invalid extension cases, and the trial `secure_prosumer` pending-ciphertext buffer's default/configured limits, hard 64-record ceiling, overflow/reset, and deferred-record release after EncryptedExtensions.
- `testcase_gpt_certificate_request.cpp` covers keeping CertificateRequest `signature_algorithms` separate from the ClientHello offer, selecting client CertificateVerify schemes from the request-specific list, and rejecting missing or malformed request extensions.
- The certificate dispatcher (`testcase_gpt_certificate.cpp`) invokes `test_tls13_server_identity_selects_registered_credential_variants()` in `testcase_gpt_certificate_verify.cpp`; it checks peer-offer ordering across registered ECDSA, RSA, RSA-PSS, ML-DSA, and SLH-DSA credentials, then verifies that the emitted CertificateVerify uses the pinned identity's key and scheme.
- `testcase_gpt_negotiation_groups_pqc.cpp`, `testcase_gpt_negotiation_pqc.cpp`, and `testcase_gpt_negotiation_key_share.cpp` cover supported-group filtering, PQC preference/classical fallback, key-share validation, and HRR retry-group behavior.
- `testcase_gpt_key_update_codec.cpp`, `testcase_gpt_key_update_record.cpp`, `testcase_gpt_key_update_traffic.cpp`, and `testcase_gpt_key_update_flow.cpp` cover KeyUpdate encoding, record boundaries, directional traffic-secret rotation, and request/response coordination.
- `testcase_gpt_post_handshake_auth_request.cpp` and `testcase_gpt_post_handshake_auth_composer.cpp` cover request-context handling and the client authentication/decline response.

These files establish source-level test coverage for the named scenarios only. They do not prove that the test executable was run in this documentation audit or that all RFC 8446/RFC 9257 requirements are implemented.

### PQC and hybrid key-share selection

The group-selection path distinguishes the peer's `supported_groups` offer from the `key_share` values actually sent in ClientHello. It filters groups against the negotiated TLS version, local compile-time/provider capability, and the local group policy. In the current TLS 1.3 selection path, supported PQC groups are placed ahead of classical groups while preserving the peer's order within each class. Key shares are separately filtered to groups that survived local support checks; their peer order is retained.

```text
ClientHello
  ├─ supported_groups: all groups the peer can use
  └─ key_share: public shares sent in this flight
          |
          v
filter by protocol version + local capability + policy
          |
          +--> PQC / hybrid groups (peer order)
          |
          +--> classical groups (peer order)
          |
          v
select preferred mutual supported group
          |
          +-- matching key_share available --> ServerHello
          |
          +-- no usable share -------------> HelloRetryRequest
                                                |
                                                v
                                         ClientHello2 key_share
```

The PQC flag is not enough by itself: the group must be locally supported and enabled by the active crypto/provider build. The current source gates the PQC selection branch on the OpenSSL 3.5-or-newer version check. A group identifier in an advisor table therefore does not prove that the current build can execute its key exchange. The selected group is a key-exchange parameter, not a cipher-suite choice; the negotiated cipher suite still determines the TLS 1.3 transcript/key-schedule hash.

### TLS 1.3 post-handshake authentication and KeyUpdate

These two mechanisms both occur after the main handshake, but they solve different problems:

| Mechanism | State transition | Does not mean |
|---|---|---|
| Post-handshake authentication (PHA) | Correlated CertificateRequest and client Certificate/CertificateVerify/Finished response | A new full handshake or TLS 1.2 renegotiation |
| KeyUpdate | Advances one direction's application traffic-secret generation | A new cipher-suite/group negotiation or certificate exchange |

PHA requires the client's empty `post_handshake_auth` ClientHello offer. A server request carries a unique request context; the response is correlated with that context and may authenticate with a certificate or decline with an empty Certificate. Eligibility depends on the negotiated authentication mode: a ticket-resumption PSK and an external PSK are not interchangeable, and the RFC 9973 certificate-authenticated external-PSK profile is a distinct gate.

KeyUpdate is protected using the current write traffic key. After receiving and authenticating it, the peer advances the corresponding read traffic secret; if a response is requested, it sends a non-requesting KeyUpdate and advances its own write direction. The current KeyUpdate handshake-message path is TLS 1.3 stream-only. DTLS 1.3 requires ACK-gated epoch transitions and old-epoch key retention, while QUIC uses its own packet-key update procedure and must not carry the TLS KeyUpdate message.

See [handshake-message behavior](tls/handshake/README.md), [protection/session flow](tls-protection-and-session.md), and [protection key schedule](protection/README.md) for the detailed call paths.

### Session lifecycle and state boundaries

tls_session owns the tls_protection object and lazily creates the relevant composer/publisher/arranger/session helpers. Each direction has its own session_info, including handshake status, protection activation, alert queue, and record-number state keyed by protection space. DTLS and QUIC helpers are session-associated because their decisions depend on negotiated state and transport-specific numbering.

The shared abstraction is therefore **session and cryptographic state**, not a shared record format:

~~~text
TLS:  handshake → TLS record → TLS record protection → stream transport
DTLS: handshake → DTLS fragmentation/record → datagram transport
                 receive: datagram → validate/order records → session
QUIC: handshake → CRYPTO frame ─┐
       app/HTTP3/QPACK → STREAM ├→ QUIC packet protection → UDP datagram
                                ┘
~~~

### Implementation boundary

These flows describe responsibilities visible in source. The presence of a message class, hint, RFC note, or construction test does not establish complete conformance to every TLS/DTLS version or QUIC feature. Keep protocol requirements, implemented code paths, and actually executed test evidence separate.

This directory documents the in-tree TLS/DTLS/QUIC protocol machinery used by the Trial secure-socket backend and by the TLS 1.3 handshake integration for QUIC. It is not the TLS engine used by every Net socket backend:

| Adapter | Secure schemes | Protocol state/engine |
|---|---|---|
| `openssl_server_socket_adapter` | TLS, DTLS | OpenSSL `SSL_CTX` / `SSL` and OpenSSL socket classes |
| `trial_server_socket_adapter` | TLS, DTLS, QUIC, QUIC2 | Hotplace `tls_session`, `tls_protection`, `tls_composer`, and transport-specific publishers |

The OpenSSL adapter delegates TLS/DTLS handshake and record processing to OpenSSL; the Trial adapter uses the in-tree message, protection, and session paths described here. Both remain below the common Net socket/server orchestration, but the shared adapter contract does not imply feature parity. In particular, OpenSSL does not select QUIC/QUIC2, and QUIC packet/frame protection is not TLS record protection. See [Basic Network Socket Layer](../basic/README.md) for the complete selection path.

### Real-code entry points: isolate crypto from integration

There are two complementary ways to study the TLS path:

- **Focused record protection:** `test/testcase/tls/testcase_tls12_aead.cpp` creates a `tls_session`, selects TLS 1.2 and cipher suite `0xc02b`, derives the key block from fixed randoms and a master secret, checks the expected client key/IV, then attempts to decrypt a captured record. This isolates key derivation and record protection without running negotiation or certificate validation.
- **End-to-end socket integration:** `test/applet/tlsserver/run_server.cpp` chooses TLS version/backend flags, builds the server socket, and uses `network_server` callbacks to echo application data. The handshake and record operations are performed below the callback by the selected backend/session path.

```text
focused testcase:
fixed inputs -> tls_protection key block -> expected key/IV checks -> record decrypt

server applet:
options -> server_socket_builder -> network_server -> TLS session/handshake
        -> completed application data -> consumer callback -> session.send()
```

Use the testcase when reasoning about cryptographic inputs and outputs; use the applet when reasoning about negotiation, socket integration, and application-data flow. Neither example alone proves complete protocol conformance: the testcase is not a full handshake, and a successful applet run covers only the exercised backend/options/peer combination.
## 4. Relationships
- [TLS/QUIC advisor](advisor/README.md) — protocol identifiers, resource indexes, and cross-advisor metadata mapping.
- [DTLS record arrangement](session/dtls_record_arrange.md)
- [DTLS record publisher](session/dtls_record_publisher.md)
- [QUIC packet publisher](session/quic_packet_publisher.md)
- [Protection and session](protection/README.md) and [session model](session/README.md) — connection-spanning state and record protection.
- [TLS key schedule](protection/tls_key_schedule.md), [transcript hash](protection/tls_transcript_hash.md), and [MtE vs EtM](protection/tls_mte_etm.md) — focused implementation/study notes for the cryptographic stages described in the protection overview.
- [Protection/session flow](tls-protection-and-session.md) — source call order for transcript checkpoints, Finished verification, derivation, and directional activation.
- [QUIC/TLS integration](quic-tls-integration.md) — TLS handshake bytes and derived secrets crossing into QUIC CRYPTO frames and packet protection.
- `sslkeylog_importer` / `sslkeylog_exporter` in `session/` — optional key-log import/export hooks for named session secrets; key-log material is sensitive.
- [TLS message model](tls-message-model.md) — record, handshake, and extension representations.
- [QUIC integration](quic/README.md) and [QUIC/TLS integration model](quic-tls-integration.md) — packet/frame transport and TLS 1.3 handshake integration.
- [TLS advisor](advisor/README.md) — identifier and parameter mapping for protocol choices.
- `sdk/crypto/` — cryptographic primitives, key operations, signatures, digests and KDF support.
- `sdk/net/basic/` — socket/secure-socket integration beneath protocol processing.
- `sdk/net/http/` — HTTP/2 and HTTP/3 consumers above the relevant transport path.
- `test/testcase/tls/` — source-level test entry points and protocol test vectors.
- `test/testcase/quic/` — QUIC packet/number/protection vectors and PCAP SIMPLE paths; see its testcase README for explicit source-level and runtime-evidence boundaries.

## 5. References
### Protocol specifications

- [RFC 5246 — TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246) — [local summary](rfc5246.md)
- [RFC 6347 — Datagram Transport Layer Security 1.2](https://www.rfc-editor.org/rfc/rfc6347) — [local summary](rfc6347.md)
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) — [local summary](rfc8446.md)
- [RFC 9147 — Datagram Transport Layer Security 1.3](https://www.rfc-editor.org/rfc/rfc9147) — [local summary](rfc9147.md)
- [RFC 9000 — QUIC](https://www.rfc-editor.org/rfc/rfc9000) — [local summary](quic/rfc9000.md)
- [RFC 9001 — Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001) — [local summary](quic/rfc9001.md)

### Online resources

- [TLS 1.3 Illustrated](https://tls13.xargs.org/)
- [TLS 1.2 Illustrated](https://tls12.xargs.org/)
- [DTLS Illustrated](https://dtls.xargs.org/)
- [QUIC Illustrated](https://quic.xargs.org/)
- [Cipher suite information](https://ciphersuite.info/cs/)
- [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures)

## 6. Additional study notes

### RFC figures transcribed as plain text

The following diagrams are retained as quick-reading aids. The authoritative wording and any corrections should be checked against the linked RFCs.

#### RFC 8446 Figure 1: Message Flow for Full TLS Handshake
````
       Client                                           Server

Key  ^ ClientHello
Exch | + key_share*
     | + signature_algorithms*
     | + psk_key_exchange_modes*
     v + pre_shared_key*       -------->
                                                  ServerHello  ^ Key
                                                 + key_share*  | Exch
                                            + pre_shared_key*  v
                                        {EncryptedExtensions}  ^  Server
                                        {CertificateRequest*}  v  Params
                                               {Certificate*}  ^
                                         {CertificateVerify*}  | Auth
                                                   {Finished}  v
                               <--------  [Application Data*]
     ^ {Certificate*}
Auth | {CertificateVerify*}
     v {Finished}              -------->
       [Application Data]      <------->  [Application Data]

              +  Indicates noteworthy extensions sent in the
                 previously noted message.

              *  Indicates optional or situation-dependent
                 messages/extensions that are not always sent.

              {} Indicates messages protected using keys
                 derived from a [sender]_handshake_traffic_secret.

              [] Indicates messages protected using keys
                 derived from [sender]_application_traffic_secret_N.

               Figure 1: Message Flow for Full TLS Handshake
````

#### RFC 8446 Figure 2: Message Flow for a Full Handshake with Mismatched Parameters
````
        Client                                               Server

        ClientHello
        + key_share             -------->
                                                  HelloRetryRequest
                                <--------               + key_share
        ClientHello
        + key_share             -------->
                                                        ServerHello
                                                        + key_share
                                              {EncryptedExtensions}
                                              {CertificateRequest*}
                                                     {Certificate*}
                                               {CertificateVerify*}
                                                         {Finished}
                                <--------       [Application Data*]
        {Certificate*}
        {CertificateVerify*}
        {Finished}              -------->
        [Application Data]      <------->        [Application Data]

             Figure 2: Message Flow for a Full Handshake with
                           Mismatched Parameters
````

#### RFC 8446 Figure 3: Message Flow for Resumption and PSK
````

          Client                                               Server

   Initial Handshake:
          ClientHello
          + key_share               -------->
                                                          ServerHello
                                                          + key_share
                                                {EncryptedExtensions}
                                                {CertificateRequest*}
                                                       {Certificate*}
                                                 {CertificateVerify*}
                                                           {Finished}
                                    <--------     [Application Data*]
          {Certificate*}
          {CertificateVerify*}
          {Finished}                -------->
                                    <--------      [NewSessionTicket]
          [Application Data]        <------->      [Application Data]


   Subsequent Handshake:
          ClientHello
          + key_share*
          + pre_shared_key          -------->
                                                          ServerHello
                                                     + pre_shared_key
                                                         + key_share*
                                                {EncryptedExtensions}
                                                           {Finished}
                                    <--------     [Application Data*]
          {Finished}                -------->
          [Application Data]        <------->      [Application Data]

               Figure 3: Message Flow for Resumption and PSK
````

#### RFC 8446 Figure 4: Message Flow for a 0-RTT Handshake
````
         Client                                               Server

         ClientHello
         + early_data
         + key_share*
         + psk_key_exchange_modes
         + pre_shared_key
         (Application Data*)     -------->
                                                         ServerHello
                                                    + pre_shared_key
                                                        + key_share*
                                               {EncryptedExtensions}
                                                       + early_data*
                                                          {Finished}
                                 <--------       [Application Data*]
         (EndOfEarlyData)
         {Finished}              -------->
         [Application Data]      <------->        [Application Data]

               +  Indicates noteworthy extensions sent in the
                  previously noted message.

               *  Indicates optional or situation-dependent
                  messages/extensions that are not always sent.

               () Indicates messages protected using keys
                  derived from a client_early_traffic_secret.

               {} Indicates messages protected using keys
                  derived from a [sender]_handshake_traffic_secret.

               [] Indicates messages protected using keys
                  derived from [sender]_application_traffic_secret_N.

               Figure 4: Message Flow for a 0-RTT Handshake

````
#### RFC 9147 Figure 2: DTLS 1.3 Record Formats
````
       struct {
           ContentType type;
           ProtocolVersion legacy_record_version;
           uint16 epoch = 0
           uint48 sequence_number;
           uint16 length;
           opaque fragment[DTLSPlaintext.length];
       } DTLSPlaintext;

       struct {
            opaque content[DTLSPlaintext.length];
            ContentType type;
            uint8 zeros[length_of_padding];
       } DTLSInnerPlaintext;

       struct {
           opaque unified_hdr[variable];
           opaque encrypted_record[length];
       } DTLSCiphertext;

                     Figure 2: DTLS 1.3 Record Formats
````
#### RFC 9147 Figure 3: DTLS 1.3 Unified Header
````
       0 1 2 3 4 5 6 7
       +-+-+-+-+-+-+-+-+
       |0|0|1|C|S|L|E E|
       +-+-+-+-+-+-+-+-+
       | Connection ID |   Legend:
       | (if any,      |
       /  length as    /   C   - Connection ID (CID) present
       |  negotiated)  |   S   - Sequence number length
       +-+-+-+-+-+-+-+-+   L   - Length present
       |  8 or 16 bit  |   E   - Epoch
       |Sequence Number|
       +-+-+-+-+-+-+-+-+
       | 16 bit Length |
       | (if present)  |
       +-+-+-+-+-+-+-+-+

                     Figure 3: DTLS 1.3 Unified Header
````
#### RFC 9147 Figure 4: DTLS 1.3 Header Examples
````
    0 1 2 3 4 5 6 7       0 1 2 3 4 5 6 7       0 1 2 3 4 5 6 7
   +-+-+-+-+-+-+-+-+     +-+-+-+-+-+-+-+-+     +-+-+-+-+-+-+-+-+
   | Content Type  |     |0|0|1|1|1|1|E E|     |0|0|1|0|0|0|E E|
   +-+-+-+-+-+-+-+-+     +-+-+-+-+-+-+-+-+     +-+-+-+-+-+-+-+-+
   |   16 bit      |     |               |     |8 bit Seq. No. |
   |   Version     |     / Connection ID /     +-+-+-+-+-+-+-+-+
   +-+-+-+-+-+-+-+-+     |               |     |               |
   |   16 bit      |     +-+-+-+-+-+-+-+-+     |   Encrypted   |
   |    Epoch      |     |    16 bit     |     /   Record      /
   +-+-+-+-+-+-+-+-+     |Sequence Number|     |               |
   |               |     +-+-+-+-+-+-+-+-+     +-+-+-+-+-+-+-+-+
   |               |     |   16 bit      |
   |   48 bit      |     |   Length      |       DTLSCiphertext
   |Sequence Number|     +-+-+-+-+-+-+-+-+         Structure
   |               |     |               |         (minimal)
   |               |     |  Encrypted    |
   +-+-+-+-+-+-+-+-+     /  Record       /
   |    16 bit     |     |               |
   |    Length     |     +-+-+-+-+-+-+-+-+
   +-+-+-+-+-+-+-+-+
   |               |      DTLSCiphertext
   |               |        Structure
   /   Fragment    /          (full)
   |               |
   +-+-+-+-+-+-+-+-+

    DTLSPlaintext
      Structure

                     Figure 4: DTLS 1.3 Header Examples
````


### Key exchange and key-schedule calculation notes

#### summarize the complex calculation process

|                     |         |                           |
| --                  | --      | --                        |
| client_key_exchange | TLS 1.2 | pre-master secret         |
| key_share           | TLS 1.3 | ECDHE                     |
| pre_shared_key      | TLS 1.3 | session-resumption, 0-RTT |

```
case client_hello
  case extension.key_share
    generate keypair
    send keypair.pubkey
  end
end

case server_hello
  case extension.key_share
    generate keypair
    send keypair.pubkey
    shared_secret = Diffie-Hellman(keypair.privkey, keypair.pubkey)
  end
  early_secret = Extract(hashalg, salt, empty_ikm)
  case 1-RTT, HRR:
    secret_handshake_derived = Expand-Label(hashalg, dlen, early_secret, "derived", empty_hash)
    secret_handshake = Extract(hashalg, secret_handshake_derived, shared_secret);
  case 0-RTT:
    secret_handshake_derived = Expand-Label(hashalg, dlen, secret_resumption_early, "derived", empty_hash)
    secret_handshake = Extract(hashalg, secret_handshake_derived, shared_secret);
  end
  secret_c_hs_traffic = Expand-Label(hashalg, dlen, secret, handshake, "c hs traffic", context_hash)
  secret_s_hs_traffic = Expand-Label(hashalg, dlen, secret, handshake, "s hs traffic", context_hash)
end

case certificate
  send certificate
end

case server_key_exchange
  case server:
    // signature algorithm (same kty of certificate)
    sign(certificate-privkey, client_hello_random + server_hello_random + curve_info + public_key)
  case client:
    verify(certificate, client_hello_random + server_hello_random + curve_info + public_key)
end

// client_key_exchange and then change_cipher_spec, encrypt and decrypt application_data
case client_key_exchange
  case client:
    generate keypair
    send keypair.pubkey
  case server:
    pre_master_secret = Diffie-Hellman(keypair.privkey, keypair.pubkey);
    // RFC 2246 5. HMAC and the pseudorandom function
    // RFC 2246 8.1. Computing the master secret
    master_secret = PRF(pre_master_secret, "master secret",
                        ClientHello.random + ServerHello.random)
                        [0..47];
    // RFC 2246 5. HMAC and the pseudorandom function
    // RFC 5246 5.  HMAC and the Pseudorandom Function
    P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) +
                           HMAC_hash(secret, A(2) + seed) +
                           HMAC_hash(secret, A(3) + seed) + ...
    A() is defined as:
        A(0) = seed
        A(i) = HMAC_hash(secret, A(i-1))
    PRF(secret, label, seed) = P_<hash>(secret, label + seed)
    // RFC 2246 5. HMAC and the pseudorandom function
    // RFC 2246 6.3. Key calculation
    key_block = PRF(SecurityParameters.master_secret,
                       "key expansion",
                       SecurityParameters.server_random +
                       SecurityParameters.client_random);
    client_write_MAC_secret[SecurityParameters.hash_size]
    server_write_MAC_secret[SecurityParameters.hash_size]
    client_write_key[SecurityParameters.key_material_length]
    server_write_key[SecurityParameters.key_material_length]
    client_write_IV[SecurityParameters.IV_size]
    server_write_IV[SecurityParameters.IV_size]
  end
end
```

- These notes are a compact working summary, not a complete or normative description of TLS key scheduling. Verify each version-specific step, label, context hash, and input against the relevant RFC and the implementation before using it to explain code behavior.
- Local implementation documents belong under [Relationships](#5-relationships), not under external References.
