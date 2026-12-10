# TLS

> Edition 1 · Revision 1146  
> Source base : Revision 1146
> Documented with GPT-6 — study, reconstruction & review

## Context

TLS is one of the largest protocol study areas in hotplace. It is not implemented as a single encryption component. The implementation spans protocol records, handshake messages, extensions, session state, transcript processing, key negotiation, key schedule, record protection, DTLS-specific processing, QUIC integration, and transport-facing handshake orchestration.

The most useful way to understand the implementation is to separate three questions:

```text
What is on the wire?
        ↓
How does the handshake change session meaning?
        ↓
Which cryptographic state protects the next bytes?
```

Those questions map to different layers of the source rather than to one monolithic TLS class.

```text
                    TLS session
                        │
        ┌───────────────┼────────────────┐
        │               │                │
        ▼               ▼                ▼
   wire protocol    handshake/state   protection
        │               │                │
     record         extensions       secrets
     handshake      negotiation      transcript
     extension      authentication   key/IV
        │               │             encrypt/decrypt
        └───────────────┼────────────────┘
                        │
                  transport use
              TCP / DTLS / QUIC
```

### Reading Path

A first reading of TLS is easier if the implementation is followed from protocol
meaning to protection rather than from individual classes:

```text
wire record / handshake
        ↓
negotiation and session state
        ↓
transcript and key schedule
        ↓
traffic secrets / protection
        ↓
transport-specific use
   ┌────┼───────────┐
   ↓    ↓           ↓
  TCP  DTLS        QUIC
   │    │           │
 TLS record     CRYPTO frame
```

This also explains the later QUIC boundary: the TLS handshake remains TLS
semantics, while the transport carrying those handshake bytes may be TCP records,
DTLS records, or QUIC CRYPTO frames.

## History

The CHANGELOG places TLS development across several distinct study stages.

- **Protocol study and initial integration**
  - Revisions 650–672: direct TLS/DTLS understanding, including `tls13.xargs.org`, `tls12.xargs.org`, and `dtls.xargs.org`.
  - Revisions 673–680: RFC 8448 TLS 1.3 handshake examples, including HelloRetryRequest, resumed 0-RTT, client authentication, and compatibility mode.
  - Revisions 682–776: TLS/DTLS client-side development and network integration.
  - Revisions 777–804: server integration with TLS, HTTP/1.1, and HTTP/2.
- **TLS/DTLS protection and cipher coverage**
  - Revisions 740–789: TLS 1.2 protection, certificates, CBC/GCM/CCM, Extended Master Secret, and key-share related work.
  - Revisions 762–781: DTLS reconstruction, fragmentation, and cipher testing.
  - Revisions 788–902: broader TLS 1.2/TLS 1.3 cipher and key-exchange coverage.
  - Revision 905: DTLS built-in reorder support.
- **Post-quantum and renewed verification**
  - Revisions 889–902: PQC/KEM work and TLS 1.3 ML-KEM hybrid groups.
  - Revisions 953 and 999: TLS 1.3 ML-DSA certificate study and subsequent SLH-DSA study.
  - Revision 994: TLS/HTTP/2/QUIC rollback checkpoint.
  - Revision 1015 onward: renewed DTLS/TLS verification and cross-platform testing.
- **TLS 1.3 resumption and early-data follow-up**
  - Revision 1132: PSK binder generation and validation use the hash associated with each identity; PSK identity/binder lists and offered key-exchange modes are checked; and early-data acceptance is tied to identity zero and the selected ticket's connection parameters.
  - Revision 1132 also bounds pending in-flight early-data ciphertext and rejected early-data ciphertext independently by byte and record-count limits. The ticket's `max_early_data_size` remains a plaintext allowance, not a ciphertext-discard budget.

- **Handshake lifecycle and transport hardening (source comparison 1133–1145)**
  - TLS 1.2 renegotiation gained explicit peer-request handling, record-sequence reserve behavior, and loopback regression coverage.
  - TLS 1.3 ticket/resumption and PSK processing expanded across mixed ticket caches, per-identity binder/hash handling, HRR continuity, selected-identity mapping, external-PSK stores, and the certificate-authenticated external-PSK profile (extension type 33).
  - Early-data handling gained more detailed eligibility, acceptance/rejection, pending-ciphertext, record-count, and discard-boundary checks.
  - TLS 1.3 KeyUpdate gained message validation, directional traffic-secret generation/activation, request/response coordination, generation-limit handling, and focused regression groups.
  - TLS 1.3 post-handshake authentication gained server request composition, client authenticated/empty-Certificate responses, request-context correlation, and PSK eligibility gates.
  - Record-protection and session work expanded around sequence limits, key-usage limits, Finished/CCS transitions, alert handling, and transport retirement.
- **PQC negotiation and hybrid key-share verification**
  - The earlier ML-KEM and hybrid-group foundation was followed by more explicit TLS 1.3 supported-group preference/fallback, local-capability filtering, key-share validation, and HRR/ClientHello2 continuity tests.
- **Revision 1146**
  - The final source commit in this range fixes a callback-session lifetime in the external-PSK loopback regression test; it does not introduce a new TLS protocol feature.

The chronology shows TLS evolving from protocol understanding into a reusable protocol/cryptographic implementation, then becoming a dependency for QUIC. The current source retains all of those layers.

## Conceptual

### TLS is a state-changing protocol, not only encryption

A TLS record can carry handshake, alert, change-cipher-spec compatibility traffic, or application data. Reading a record can therefore change the interpretation of subsequent records.

```text
record
  ↓
handshake message
  ↓
session negotiation
  ↓
transcript / secrets / protection state
  ↓
next record is interpreted under new state
```

The encryption operation is consequently downstream of protocol state.

### Three interacting state domains

The implementation can be understood as three related state domains:

```text
Protocol state
  ├─ TLS version
  ├─ negotiated cipher suite
  ├─ handshake message status
  ├─ extensions / selected parameters
  └─ alerts

Cryptographic state
  ├─ transcript hash
  ├─ pre-master / shared secret
  ├─ traffic secrets
  ├─ key / IV
  └─ record number / protection space

Transport framing state
  ├─ TLS record boundaries
  ├─ DTLS epoch / sequence
  ├─ DTLS handshake fragmentation
  └─ QUIC packet number space
```

`tls_session` is the meeting point of these domains; the concrete wire structures remain in record, handshake, extension, and QUIC modules.

### TLS consumes cryptography; it does not own the primitive substrate
TLS selects and composes cryptographic operations according to handshake state, negotiated parameters, transcript state, and protocol version. The reusable key, hash, MAC, signature, AEAD, and key-exchange capabilities belong to `sdk/crypto`; TLS owns when and why those operations are invoked and how their results change protocol state.

This is the same boundary seen from the other direction in COSE/JOSE: those
security-object layers also select keys and algorithms, but they add their own
message, recipient, and serialization semantics. `crypto` therefore answers the
operation question; the consuming protocol answers the meaning-and-state question.

### From key share to traffic keys

TLS key establishment is easiest to follow when the values are named by their role rather than all being called a "key":

```text
negotiated group
      │
      ▼
crypto_keyexchange
  ├── local private key (retained locally)
  └── public key share (sent in ClientHello / ServerHello)
                 │
                 ▼
        peer share processing
                 │
                 ▼
           shared secret
                 │
                 ▼
     TLS 1.3 transcript-dependent
             key schedule
                 │
                 ▼
       handshake / traffic secrets
                 │
                 ▼
        record-protection keys
```

The key-share extension is a TLS handshake representation of group-specific public material; it is not a serialization of the local private key and is not itself the shared secret. `crypto_keyexchange` performs the group-level key generation, share extraction, exchange, or KEM operation. TLS chooses and negotiates the group, manages the handshake state, and passes the resulting secret into the key schedule. The schedule then derives the secrets and traffic keys used for protection.

The same distinction matters for hybrid groups: the selected group's metadata defines component layout and interpretation. A public share can contain more than one component, so its bytes must be decoded according to the negotiated group rather than treated as an arbitrary public-key blob.

### TLS 1.2 and TLS 1.3 are different protection models

TLS 1.2 retains the older master-secret/key-block model and supports CBC/HMAC as well as AEAD suites. TLS 1.3 uses a transcript-driven HKDF key schedule and traffic secrets, with AEAD record protection.

The implementation therefore keeps the common session/protection interface while branching internally according to version and protection mode.

### TLS and QUIC share the handshake, not the record layer

QUIC uses TLS 1.3 handshake semantics and key schedule, but does not carry TLS handshake messages inside ordinary TLS records.

```text
TLS over TCP
    TLS handshake
        ↓
    TLS record
        ↓
    TCP stream

TLS inside QUIC
    TLS handshake bytes
        ↓
    QUIC CRYPTO frame
        ↓
    QUIC packet
        ↓
    QUIC packet protection
```

This distinction explains why `tls_session` and `tls_protection` are reusable from the QUIC implementation while TLS record classes remain separate from QUIC packet classes.


### KeyUpdate, PHA, and renegotiation are different operations

These mechanisms all occur after a connection has started, but they change different parts of the protocol state:

| Mechanism | Protocol | What changes | What does not happen |
|---|---|---|---|
| KeyUpdate | TLS 1.3 | One direction's application traffic-secret generation | No new cipher-suite/group negotiation; no full handshake |
| Post-handshake authentication | TLS 1.3 | Adds a certificate-authentication exchange tied to a request context | Does not replace the main handshake or act as TLS 1.2 renegotiation |
| Renegotiation | TLS 1.2 | Runs another handshake within the existing connection | Is not a TLS 1.3 traffic-key update |

```text
completed handshake
       |
       +--> TLS 1.3 KeyUpdate
       |      rotate one direction's application traffic keys
       |
       +--> TLS 1.3 PHA
       |      request / authenticate / decline client identity
       |
       +--> TLS 1.2 renegotiation
              run a new TLS 1.2 handshake on the connection
```

The distinction matters when reading the implementation: KeyUpdate is a post-handshake key-generation transition, PHA is a separately correlated authentication exchange, and TLS 1.2 renegotiation re-enters handshake negotiation.


## Cross-Topic Boundary

TLS owns the handshake, transcript/key schedule, authentication negotiation, and TLS record protection semantics. It uses the shared `crypto` substrate rather than defining the underlying cryptographic primitives.

For ordinary TLS/HTTP operation:

```text
HTTP/1.1 or HTTP/2
        ↓
   TLS application data
        ↓
    TLS record
        ↓
     TCP stream
```

For QUIC, the wire relationship changes:

```text
TLS handshake bytes
        ↓
   QUIC CRYPTO frame
        ↓
    QUIC packet
        ↓
        UDP
```

Thus TLS semantics are reused by QUIC without turning QUIC into a TLS-record transport.

## Structural

### The TLS implementation layers

```text
tls_session
     │
     ├── protection_context
     │      └── negotiation
     │
     ├── tls_protection
     │      ├── transcript
     │      ├── key schedule
     │      ├── secrets
     │      └── encryption / decryption
     │
     ├── tls_handshake
     │      └── concrete handshake messages
     │
     ├── tls_extension
     │      └── concrete extensions
     │
     ├── tls_record
     │      └── record content types
     │
     └── transport-specific session support
            ├── DTLS
            └── QUIC
```

The class names are useful navigation anchors, but the stable structure is **session → protocol objects → cryptographic protection → transport integration**.

### Record layer

`tls_record` owns the record boundary and common header/protection handling. Concrete record classes represent content types such as handshake, alert, application data, and compatibility change-cipher-spec traffic.

```text
incoming bytes
      ↓
tls_record::read()
      ↓
record header
      ↓
record body
      ↓
optional decrypt
      ↓
content-specific reader
```

For writing, the direction is reversed:

```text
content object
      ↓
record body
      ↓
record protection
      ↓
record header
      ↓
wire bytes
```

The record layer therefore connects protocol framing to cryptographic protection.

### Handshake layer

`tls_handshake` provides the common lifecycle:

```text
read/write
   ↓
header
   ↓
preprocess
   ↓
body
   ↓
postprocess
   ↓
scheduled follow-up work
```

Concrete classes implement message-specific bodies such as ClientHello, ServerHello, Certificate, CertificateVerify, EncryptedExtensions, Finished, NewSessionTicket, and the TLS 1.2 key-exchange messages.

The important point is that `do_postprocess()` is not merely cleanup. Handshake processing can update transcript state, derive secrets, change protection state, schedule extensions, or affect the next handshake action.

### Extension layer

Extensions are modeled as another protocol object family below handshake messages.

```text
Handshake
   │
   └── extension vector
          ├── supported_versions
          ├── supported_groups
          ├── key_share
          ├── signature_algorithms
          ├── server_name
          ├── ALPN
          ├── PSK
          ├── early_data
          ├── QUIC transport parameters
          └── other / unknown
```

This is important because TLS 1.3 moves much of the negotiation surface into extensions. The extension classes therefore participate in both wire decoding and semantic negotiation.

### Negotiation

`protection_context` stores the offered/available cryptographic parameters and performs selection.

```text
ClientHello
   ├── cipher suites
   ├── supported versions
   ├── supported groups
   ├── signature algorithms
   └── key-share groups
             │
             ▼
      protection_context
             │
             ▼
      negotiated parameters
```

The result feeds `tls_protection`, which then uses the selected version, cipher suite, hash, and key-exchange material to establish cryptographic state.

For TLS 1.3 resumption, the offered PSK identities and binders form parallel
ordered vectors. Each binder is calculated with the hash associated with its
own ticket; the negotiated cipher suite must be hash-compatible with the
selected identity. A ClientHello that offers `pre_shared_key` also carries
`psk_key_exchange_modes`. The server may select only an offered mode, and the
ServerHello key-share shape must agree with that selection: `psk_ke` has no
key share, while `psk_dhe_ke` uses a compatible share. The client's
`selected_identity` validation is against the identities actually offered. The
ClientHello must also carry `psk_key_exchange_modes` before the PSK offer, and
`pre_shared_key` must be the final ClientHello extension. The writer moves that
extension to the end; the reader rejects a non-final PSK extension before
processing its binder.

### Transcript and key schedule

`tls_protection` owns the bridge between handshake semantics and cryptographic state.

For TLS 1.3 the implementation follows the conceptual sequence:

```text
ClientHello / ServerHello
          ↓
      key agreement
          ↓
      shared secret
          ↓
      early / handshake secrets
          ↓
  client/server handshake traffic secrets
          ↓
       application secrets
          ↓
        key + IV
          ↓
       record/packet protection
```

The transcript hash is part of this calculation rather than an independent logging feature.

For TLS 1.2 the path is different:

```text
pre-master secret
      ↓
master secret
      ↓
key block
 ├── client MAC secret
 ├── server MAC secret
 ├── client write key
 ├── server write key
 ├── client IV
 └── server IV
```

The common protection object hides these version-specific derivation paths behind the session.

### Protection and encryption

The protection implementation separates:

```text
tls_protection
   ├── negotiation
   ├── transcript
   ├── secret calculation
   └── protection API
          │
          ├── AEAD
          ├── CBC/HMAC
          └── header/AAD/IV construction
```

The AEAD implementation is therefore not the TLS protocol itself. It consumes protocol-derived keying material and record metadata.

For TLS 1.2, AAD incorporates sequence number, content type, version, and length. DTLS additionally incorporates epoch and the datagram sequence number.

### Session as the state hub

`tls_session` keeps per-direction information, protection status, record numbers, alerts, scheduled handshakes/extensions, and the selected session type:

```text
tls_session
 ├── direction[client/server]
 │    ├── handshake status
 │    ├── protection enabled
 │    ├── record number / packet space
 │    └── alerts
 │
 ├── tls_protection
 ├── handshake queue
 ├── scheduled extensions
 ├── DTLS support
 └── QUIC support
```

This explains why TLS, DTLS, and QUIC can share the same session/protection foundation while keeping different wire formats.

### DTLS specialization

DTLS reuses TLS handshake semantics but adds datagram-specific state:

```text
DTLS record
 ├── epoch
 ├── record sequence
 └── fragment

DTLS handshake
 ├── message sequence
 ├── fragment offset
 └── fragment length
```

The implementation contains explicit reconstruction handling for fragmented handshake messages and keeps epoch/sequence information in session state.

The DTLS path is useful to read as a receive/send pair rather than as a larger TLS record API. On receive, `dtls_record_arrange` reconstructs an ordered record view from datagram-oriented input, using epoch and record sequence information before records are handed to TLS processing. On send, `dtls_record_publisher` performs the opposite boundary work: TLS handshake material is split into DTLS handshake fragments and published as DTLS records suitable for datagram transport.

```text
receive                                      send
datagram                                     TLS handshake
   ↓                                              ↓
dtls_record_arrange                         dtls_record_publisher
   ↓                                              ↓
ordered DTLS records                       fragmented DTLS records
   ↓                                              ↓
TLS processing                              datagram output
```

This makes an important distinction from the TLS stream model: DTLS must explicitly handle datagram ordering, epoch/sequence state, retransmission-related processing, and handshake fragmentation.

### Transport-facing orchestration

The protocol objects do not themselves define the entire socket handshake loop. `tls_composer` and the trial socket classes provide the orchestration layer.

```text
trial socket
    ↓
tls_composer
    ↓
construct / send handshake records
    ↓
receive / parse peer records
    ↓
tls_session state changes
    ↓
next handshake action
```

The same composer family also has a QUIC handshake path, showing where TLS semantics meet transport-specific packet construction.

## Flow

### TLS 1.3 full handshake

```text
ClientHello
  ├── supported_versions
  ├── key_share
  ├── signature_algorithms
  └── other extensions
        ↓
ServerHello
  ├── selected version
  ├── selected cipher suite
  └── key_share
        ↓
shared secret / handshake secrets
        ↓
EncryptedExtensions
        ↓
Certificate / CertificateVerify
        ↓
Finished
        ↓
application traffic secrets
        ↓
protected application data
```

### TLS 1.3 PSK / 0-RTT

```text
ClientHello
 ├── psk_key_exchange_modes
 ├── early_data (when eligible)
 ├── optional key_share
 └── pre_shared_key (identities + matching binders; last extension)
        ↓
server validates identity/binder and offered mode
        ↓
ServerHello
 ├── selected_identity
 └── key_share consistent with selected mode
        ↓
identity-specific PSK / early secret
        ↓
0-RTT acceptance decision
 ├── accept only identity zero with matching ticket/connection parameters
 └── otherwise reject; do not deliver rejected early plaintext
        ↓
handshake traffic secrets
        ↓
Finished
        ↓
1-RTT application data
```

The implementation keeps three limits distinct: the ticket's plaintext
`max_early_data_size`, the pending ciphertext buffer bound while the server
is deciding, and the rejected-ciphertext discard bound after rejection.
Pending and discarded ciphertext are bounded independently by bytes and
record count; HRR preserves the cumulative rejected-record accounting.

### TLS 1.3 KeyUpdate

KeyUpdate changes application traffic keys independently in each direction. The message is protected with the current sending key; after processing it, the corresponding direction advances to the next traffic-secret generation.

```text
peer KeyUpdate(request_update = 1)
       |
       v
authenticate under current read key
       |
       v
derive next read traffic secret / key / IV
       |
       v
pending response obligation
       |
       v
send KeyUpdate(request_update = 0) under current write key
       |
       v
derive next write traffic secret / key / IV
       |
       v
subsequent records use the new directional generation
```

The current message path is TLS 1.3 stream-specific. DTLS 1.3 uses ACK-gated epoch transitions and QUIC uses its own packet-key update procedure; neither should be described as carrying this TLS KeyUpdate message.

### TLS 1.3 post-handshake authentication

```text
main TLS 1.3 handshake completes
       |
       v
server checks post_handshake_auth offer and eligibility
       |
       v
protected CertificateRequest(request_context)
       |
       v
client matches request_context
       |
       +----------------------------+
       |                            |
       v                            v
Certificate                    empty Certificate
CertificateVerify              Finished
Finished
       |                            |
       +--------------+-------------+
                      |
                      v
              server validates response
```

The request context correlates the response with the request. The current implementation distinguishes a full handshake, ticket resumption ([RFC 9846](https://www.rfc-editor.org/rfc/rfc9846)), and external PSK authentication using the [RFC 9973](https://www.rfc-editor.org/rfc/rfc9973) certificate-authenticated external-PSK profile (extension type 33). Ordinary external PSK alone does not satisfy that profile gate.

### TLS 1.3 PQC / hybrid group selection

```text
ClientHello
  ├─ supported_groups: peer-supported set
  └─ key_share: public shares actually sent
          |
          v
server filters by TLS version and local crypto capability
          |
          v
prefer highest-priority mutual PQC / hybrid group
          |
          +-- if none, select mutual classical group
          |
          v
is the selected group's share already present?
          |
       +--+--+
       |     |
      yes    no
       |     |
       v     v
   ServerHello  HelloRetryRequest(selected_group)
                    |
                    v
              ClientHello2(key_share)
                    |
                    v
                ServerHello
```

The PQC/hybrid choice belongs to the key-exchange group and key-share layer, not to the TLS cipher-suite name. After the group produces the shared secret, TLS 1.3 uses the negotiated hash and transcript context in its normal key schedule. Local provider/capability filtering and the HRR retry group are part of the implementation decision, not merely a peer-offer preference.

### TLS 1.2 renegotiation

```text
peer HelloRequest / local sequence-reserve trigger
                 |
                 v
      TLS 1.2 renegotiation handshake
                 |
                 v
     both Finished messages complete
                 |
                 v
       application data resumes
```

The Trial client handles a peer-initiated request before sending the caller's next application bytes and can attempt renegotiation near its reserved record-sequence boundary. This is separate from TLS 1.3 KeyUpdate.

### TLS 1.2

```text
ClientHello
   ↓
ServerHello
   ↓
Certificate / key exchange
   ↓
ClientKeyExchange
   ↓
pre-master secret
   ↓
master secret / key block
   ↓
ChangeCipherSpec / Finished
   ↓
protected application data
```

### DTLS

```text
UDP datagrams
    ↓
DTLS record
    ↓
epoch / sequence
    ↓
handshake fragment
    ↓
reassembly
    ↓
TLS handshake processing
```

DTLS 1.3 adds ACK content type 26. It acknowledges records by epoch and record sequence number; it does not acknowledge the handshake `message_seq` field. Keep record acknowledgement separate from handshake-flight retransmission. In the current source, `tls_record_ack` parses the length-prefixed record-number vector but does not expose it as application state, and its writer emits an empty vector, so this parser is not a complete loss-recovery manager.

### TLS + QUIC

```text
TLS ClientHello / ServerHello / ...
              ↓
        TLS session state
              ↓
       QUIC CRYPTO frame
              ↓
          QUIC packet
              ↓
      QUIC packet protection
```

The TLS key schedule is therefore shared conceptually with QUIC, while QUIC owns packet numbering, packet protection layout, and frame transport.

QUIC v1 and v2 share TLS 1.3 handshake-message semantics but are not wire-identical: long-header packet-type mappings, Initial salts, and HKDF labels are version-specific. The session's QUIC version selects the packet interpretation and Initial protection inputs. QUIC also has four encryption levels (Initial, 0-RTT, Handshake, 1-RTT) but three packet-number spaces (Initial, Handshake, Application Data); 0-RTT and 1-RTT share the Application Data packet-number space while using distinct keys.

## Study & Verification

### Protocol understanding

The repository contains dedicated understanding cases for TLS 1.2, TLS 1.3, and DTLS:

- `testcase_understand_tls12`
- `testcase_understand_tls13`
- `testcase_understand_dtls`

These are useful because they preserve the protocol reasoning separately from the production implementation.

### RFC 8448 executable traces

`testcase_rfc8448_2` through `testcase_rfc8448_7` reconstruct the RFC 8448 TLS 1.3 examples, covering simple 1-RTT, HelloRetryRequest, resumed 0-RTT, client authentication, and compatibility-mode paths.

### Construction tests

`testcase_construct_tls`, `testcase_construct_dtls12_1`, `testcase_construct_dtls12_2`, and `testcase_construct_dtls13` exercise construction of protocol objects rather than relying only on live sockets.

### Cryptographic tests

The Revision 1132 follow-up is exercised by focused regression cases in
`testcase_gpt_psk.cpp`, `testcase_gpt_psk_offer.cpp`, and
`testcase_gpt_early_data.cpp`. The cases cover mixed SHA-256/SHA-384 ticket
binders, identity/binder alignment, selected-identity and mode validation,
0-RTT eligibility and acceptance, and bounded pending/rejected ciphertext
handling. Duplicate extension types are rejected before a duplicate body can
change PSK or early-data state.

The user-reported public Release run `ctest -C Release --output-on-failure`
passed all 12 tests (0 failures), including `test-tls`. This is recorded as
user-executed verification; it is not a claim that this documentation update
ran the test suite.

Representative tests include:

- `testcase_pre_master_secret`
- `testcase_tls12_aead`
- `testcase_mlkem_encoding`

The implementation also contains SSLKEYLOG import/export support, which connects derived TLS secrets to encrypted traffic analysis and replay.

### PQC and hybrid group negotiation

The negotiation tests separate the peer's `supported_groups` list from the `key_share` values actually sent in ClientHello1. They cover TLS-version eligibility, local group-policy/capability filtering, PQC preference, classical fallback, no-common-group failure, key-share validation, and HRR/ClientHello2 continuity. Useful source groups include `testcase_gpt_negotiation_groups.cpp`, `testcase_gpt_negotiation_key_share.cpp`, and `testcase_gpt_negotiation_pqc.cpp`.

### KeyUpdate, post-handshake authentication, and renegotiation

The post-handshake test groups exercise different lifecycle boundaries:

- `testcase_gpt_key_update_codec.cpp`, `testcase_gpt_key_update_record.cpp`, `testcase_gpt_key_update_traffic.cpp`, and `testcase_gpt_key_update_flow.cpp` cover the KeyUpdate payload, record boundary, directional traffic-material rotation, generation limits, and request/response coordination.
- `testcase_gpt_post_handshake_auth_request.cpp` and `testcase_gpt_post_handshake_auth_composer.cpp` cover the request context, CertificateRequest composition, client Certificate/CertificateVerify or empty-Certificate response, and PSK-resumption/profile eligibility.
- `testcase_gpt_renegotiation_policy.cpp`, `testcase_gpt_renegotiation_signaling.cpp`, and the TLS 1.2 loopback renegotiation case cover the TLS 1.2 policy/signaling and live composer/socket path.

These are source-level testcase responsibilities. Their presence documents the scenarios represented in the test tree; it does not mean this documentation pass executed them.

### Interoperability and capture replay

The TLS test tree contains real client/server traces for:

```text
TLS 1.2
TLS 1.3
DTLS 1.2
HTTP/1.1 over TLS
HTTP/2 over TLS
TLS 1.3 ML-KEM / hybrid groups
```

The PCAP/YAML replay tests connect these captures to reproducible protocol verification.

## Cross-Topic Verification

TLS verification uses several complementary forms rather than a single test style. RFC examples verify protocol-defined constructions; cryptographic tests isolate protection primitives and state transitions; interoperability captures verify real wire behavior; PCAP/YAML replay makes selected traffic reproducible.

```text
TLS study
   ├── RFC examples / known vectors
   ├── construction tests
   ├── crypto tests
   └── interoperability
            │
            ▼
          PCAPNG
            │
        SSLKEYLOG
            │
            ▼
       YAML replay
            │
      ┌─────┴─────┐
      ▼           ▼
    TLS/DTLS     QUIC/TLS
```

The last branch is intentionally shared with QUIC: TLS supplies handshake semantics and key material, while QUIC replay owns QUIC packet/frame interpretation. PCAPNG is the observation artifact; it does not become part of TLS's protocol semantics.

## Status

| Area | Revision 1146 state |
|---|---|
| TLS 1.2 protocol / protection | implemented and extensively tested |
| TLS 1.3 protocol / protection | implemented and extensively tested |
| TLS handshake messages | broad implementation |
| TLS extensions | broad implementation |
| Transcript / key schedule | implemented |
| AEAD / CBC-HMAC protection | implemented and tested |
| DTLS 1.2 | implemented and tested |
| DTLS fragmentation / reconstruction | implemented and tested |
| TLS 1.3 ML-KEM / hybrid key exchange | tested |
| TLS 1.3 ML-DSA certificate path | tested |
| PSK binder hash agility (SHA-256 / SHA-384) | implemented and regression-tested |
| PSK identity/binder alignment and key-exchange-mode validation | implemented and regression-tested |
| 0-RTT eligibility and selected-ticket acceptance checks | implemented and regression-tested |
| Pending and rejected 0-RTT ciphertext bounds | implemented and regression-tested |
| TLS 1.3 PQC / hybrid group preference, fallback and HRR key-share continuity | implemented and regression-tested |
| TLS 1.3 KeyUpdate directional generation and request/response flow | implemented and regression-tested; TLS stream only |
| TLS 1.3 post-handshake authentication | implemented and regression-tested for supported full-handshake, ticket-resumption and RFC 9973 type-33 profile paths |
| TLS 1.2 renegotiation policy and loopback flow | implemented and regression-tested |
| Real TCP/TLS interoperability | tested |
| HTTP/1.1 / HTTP/2 over TLS | tested |
| PCAP + SSLKEYLOG replay | implemented and tested |
| QUIC TLS handshake integration | substantial / ongoing |
| `tls_composer` QUIC integration | remaining integration work exists |
| `network_server` integration | active adjacent work |

The Revision 1146 entries above are limited to behavior present in the inspected source and represented by the recorded regression suite. The KeyUpdate status is intentionally limited to TLS 1.3 stream sessions; DTLS 1.3 and QUIC use different key-update lifecycles. Testcase presence is source-level evidence, not a claim that this documentation pass ran the suite. They do not imply that every TLS 1.3 resumption, early-data, or post-handshake requirement has been completed. Most of the TLS protocol and cryptographic foundation is already a substantial completed study/implementation area; the open work is primarily at the orchestration and transport-integration boundaries.

## Related topics

```text
                    ASN.1 / X.509
                          │
                          ▼
TCP ────────────────►  TLS  ◄────────────── KEM / PQC
                          │
                 ┌────────┴────────┐
                 │                 │
                DTLS              QUIC
                 │                 │
                UDP              HTTP/3
```

TLS therefore owns the handshake/security semantics shared with QUIC, while TCP/DTLS/QUIC own their respective transport or packet boundaries.

---

```text
┌──────────────────────────────────────┐
│ hotplace study                       │
│ Edition 1 · Revision 1146            │
│ Documented with GPT-6                │
│ — study, reconstruction & review     │
└──────────────────────────────────────┘
```
