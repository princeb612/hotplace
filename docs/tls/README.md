# TLS

> Edition 2 · Revision 1165  
> Source base : Revision 1165
> Documented with GPT-6
> — source structure, implementation & tests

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

## Learning Path

TLS is easiest to learn by moving from the wire format toward the state that
gives each message its meaning:

```text
TLS record and handshake messages
              ↓
version / cipher / extension negotiation
              ↓
transcript and handshake state
              ↓
key exchange and key schedule
              ↓
traffic secrets and record protection
              ↓
connection lifecycle and application data
```

Start with a simple TLS 1.2 and TLS 1.3 handshake, then compare how the two
versions establish and use protection state. Add HelloRetryRequest, session
resumption, and early data only after the basic handshake and transcript are
clear. This order makes it easier to understand why the same wire message can
have different consequences depending on the negotiated version and current
session state.

The next step is to separate the transport models:

- **TLS over TCP** carries handshake and application data in TLS records.
- **DTLS** preserves TLS handshake semantics while adding datagram-oriented
  record sequencing, fragmentation, and reordering concerns.
- **TLS with QUIC** reuses TLS 1.3 handshake semantics and key-schedule
  concepts, but carries handshake bytes in QUIC CRYPTO frames rather than TLS
  records.

After the transport distinction, study the connection-lifecycle mechanisms:
PSK resumption and early data, TLS 1.2 renegotiation, TLS 1.3 KeyUpdate,
post-handshake authentication, and PQC/hybrid key-share negotiation. They
change different parts of the session and should not be treated as variations
of one generic "re-handshake" operation.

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

The same distinction matters for hybrid groups: the selected group's metadata defines component layout and interpretation. A public share can contain more than one component, so its bytes must be decoded according to the negotiated group rather than treated as an arbitrary public-key blob. After the main-handshake TLS 1.3 Server Finished succeeds, the implementation clears the ephemeral ClientHello/ServerHello key-share key pairs, the derived shared secret, and the selected key-share group list. The handshake and application traffic secrets already derived from that exchange remain available for their later consumers.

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

For TLS 1.3 PHA, the client identity is selected against the policy carried by each CertificateRequest, rather than reusing the main-handshake identity automatically. The request context identifies the pending exchange and its signature policy:

```text
CertificateRequest
  ├─ request_context
  ├─ signature_algorithms
  └─ signature_algorithms_cert (when present)
             |
             v
   request-scoped policy lookup
             |
             v
   compatible client identity
             |
             v
   pin identity to request_context
             |
       +-----+------+
       |            |
       v            v
  Certificate  CertificateVerify
   same chain     same key + scheme
```

A request without `signature_algorithms_cert` uses the RFC 9846 fallback to `signature_algorithms` for certificate-signature policy. A request with no compatible configured identity can be answered with an empty Certificate list (decline); a selected identity is retained for that request so Certificate and CertificateVerify cannot independently choose different credentials. Distinct outstanding request contexts keep their identity and policy state separate.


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

For the Trial server, ALPN negotiation parses the ClientHello `ProtocolNameList` as individual length-prefixed opaque byte strings and compares complete protocol identifiers. A zero-length or truncated `ProtocolName` is malformed and produces a fatal `decode_error`; a byte sequence embedded inside a different identifier is not a match. Only an exact offered identifier can be selected and scheduled in the server response. In strict mode, an empty server list or no exact match queues a fatal `no_application_protocol` alert and terminates the handshake. An absent ALPN extension is not rejected solely because the server list is empty. The explicit no-strict session option and PCAP replay exemption are fixture/replay behavior. On the client side, the current `protection_context` retains the exact ClientHello ALPN list; a ServerHello or EncryptedExtensions acknowledgement must contain one protocol from that list. Unsolicited, unoffered, or multi-entry selections are rejected with fatal `illegal_parameter` before the selected protocol is published.

### OCSP stapling and extension-writer failure

The `status_request` extension is an opt-in request for certificate status, not
a statement that the peer certificate has already been validated. The
application supplies the stapled DER `OCSPResponse` for the current TLS
Session; response freshness and certificate association must match the
selected leaf certificate.

```text
TLS 1.2
ClientHello(status_request)
        |
        v
ServerHello(status_request acknowledgement)
        |
        v
Certificate
        |
        v
CertificateStatus(OCSPResponse)   [optional]

TLS 1.3
ClientHello(status_request)
        |
        v
EncryptedExtensions
        |
        v
Certificate
  └── leaf CertificateEntry
        └── status_request(OCSPResponse)
```

The TLS 1.2 acknowledgement is an empty ServerHello extension; the response
itself is the CertificateStatus handshake message after Certificate. TLS 1.3
does not acknowledge status_request in ServerHello: the response is carried
inside the leaf CertificateEntry. The TLS 1.2 response may be omitted even
after acknowledgement. The deprecated `status_request_v2` path is not
implemented.

The SDK handles the extension and response wire format. It does not claim to
validate the OCSP response signature, responder trust, certificate binding,
freshness, or revocation status. Those checks remain with the application or
certificate-validation provider.

Extension writers can fail while a handshake message is being serialized.
When failure occurs before record protection consumes sequence/key state, the
Trial composer sends a fatal `internal_error` alert using the still-valid
write state. If protection or transport handoff has already advanced or become
ambiguous, the Session is retired instead of attempting an unsafe retry. The
same pre-protection failure rule is applied to the TLS 1.3 PHA
CertificateRequest composer path. Debug trace output identifies the Session,
direction, handshake, extension, serialization stage, body size, and error.

### Negotiation

`protection_context` stores the offered/available cryptographic parameters and performs selection.

For TLS 1.2 server cipher-suite selection, the eligible peer-offered suites are filtered by local support and version; certificate-authenticated suites must also match the available server identity and the peer's signature_algorithms offer. Compatible ECDHE AES-256-GCM suites are preferred; otherwise, an offered and compatible `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` is selected ahead of weaker suites. The equal-strength ECDHE-ECDSA AES-128-GCM suite keeps its relative peer-offer order. The server never selects an unoffered suite or forces RSA when the offered signature algorithms and available identity do not support it. TLS 1.3 selection retains peer-offer order, including the separate external-PSK hash constraint.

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

TLS 1.3 server certificate selection is a separate decision from cipher-suite and key-share selection. The server follows the peer's `signature_algorithms` order, finds a compatible registered signing key and its matching leaf certificate, and pins the resulting identity to the Session. For both TLS 1.2 and TLS 1.3 server authentication, RSA and RSASSA-PSS leaf keys must have a modulus of at least 2048 bits: undersized candidates are skipped during identity selection, and the Certificate writer checks the leaf public key again immediately before DER serialization. This RSA-specific floor does not apply to ECDSA, EdDSA, or other non-RSA key types. The Certificate and CertificateVerify messages reuse that same certificate, key, and SignatureScheme:

```text
ClientHello.signature_algorithms (peer order)
                    |
                    v
       compatible signing key + certificate
                    |
                    v
         Session pins selected identity
                    |
          +---------+---------+
          |                   |
          v                   v
      Certificate       CertificateVerify
       same leaf        same key + scheme
```

This selection is not the same as choosing a TLS cipher suite or a supported group. The first usable offered SignatureScheme wins; another Session can independently select a different credential.

The certificate-chain signature policy is a separate filter. `signature_algorithms_cert` constrains signatures that the peer must validate in the transmitted certificate chain; it does not constrain the self-signature of a self-signed leaf, because that certificate is not being validated as a chain signature. A self-signed leaf can therefore remain the sole Certificate entry even when its own signature scheme is absent from that extension.

### Version eligibility: from offer to selected ServerHello

The version identifier table is a catalogue, while its support flag controls ordinary eligibility. TLS 1.0/1.1 and DTLS 1.0/1.1 remain recognizable identifiers but are not eligible for normal advertisement or selection. The negotiation path also applies a minimum TLS specification level of 1.2, so an explicit range beginning at 1.0 or 1.1 cannot lower the effective floor. When a TLS ClientHello includes `supported_versions`, its `legacy_version` must independently be `0x0303`, regardless of the modern versions offered in the extension. When the extension is absent, `legacy_version` values `0x0301` and `0x0302` are still rejected with fatal `protocol_version`; extension absence does not permit TLS 1.0/1.1. These handshake-field checks do not constrain the TLS record header: RFC 8996 permits any `0x03xx` legacy record version for a ClientHello. QUIC carries the same TLS ClientHello semantics without a TLS record header, while DTLS uses its separate version encoding.

```text
ClientHello version offer
   ├─ supported_versions vector
   └─ legacy_version fallback when the extension is absent
                 |
                 v
      peer offer ∩ local eligible versions
      (support flag + transport family)
                 |
          +------+------+
          |             |
      no overlap     overlap
          |             |
          v             v
      low_version   select version/suite
                        |
                        v
                 ServerHello received
                        |
              extension value or legacy_version
                        |
                        v
            mapped specification level < 1.2?
                  /             \\
                yes              no
                 |                |
                 v                v
        fatal protocol_version  continue validation
```

TLS and DTLS use the same minimum specification level but retain separate transport-family checks. For DTLS, the advisor maps each DTLS wire version to a TLS specification level; numeric ordering of DTLS wire values must not be used as a version comparison. A failed server-side offer intersection is reported as `low_version`; a client receiving a deprecated selected ServerHello version queues fatal `protocol_version` and fails the handshake.

For TLS 1.3 resumption, the offered PSK identities and binders form parallel
ordered vectors. Each binder is calculated with the hash associated with its
own ticket; the negotiated cipher suite must be hash-compatible with the
selected identity.

On the server, a cached ticket's lifetime is evaluated from its server-side
issuance time before suite/hash and binder-length compatibility filtering.
An expired ticket can therefore be retired even when its hash or binder length
does not fit the current offer. If earlier identities are skipped or retired,
`selected_identity` still refers to the identity's original position in the
ClientHello vector; it is not an index into the server's cache after filtering.
This distinction connects ticket lifecycle to the wire-level identity mapping.
The detailed source boundary is recorded in the
[TLS/DTLS/QUIC review](../../review/tls-dtls-quic-development-path.md).

A ClientHello that offers `pre_shared_key` also carries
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

The Session also owns the lifetime of the selected TLS 1.3 server signing identity. Its first usable identity remains pinned for Certificate and CertificateVerify and is cleared when handshake state is reset. The main-handshake Server Finished retires ephemeral key-share material, but does not discard the traffic secrets derived from it.

A full Session retains its calculation history by default. Builder-created Trial TLS/DTLS/QUIC server sockets can enable lightweight retention after both Finished events and a successful status hook. The retained state is transport-specific: TCP TLS keeps application record protection and exporter/resumption state; DTLS keeps flight and record-number protection until acknowledgement retirement is available; QUIC keeps packet-space protection until packet-space retirement is available.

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

### ECDH group strength floor

RFC 9325 §4.5 requires TLS and DTLS implementations not to negotiate ECDH groups below 224 bits. The group registry marks the legacy 163-, 160-, 192-, and 193-bit curves as unavailable, so the same capability boundary applies to default TLS/DTLS `supported_groups` offers, explicit local group configuration, server mutual-group selection, and TLS 1.3/DTLS 1.3 `key_share` generation. Curves at exactly 224 bits, including `secp224k1` and `secp224r1`, remain eligible. The separate OpenSSL socket adapter does not use the Trial group policy; its checked `openssl_tls_context::set_group_list_checked()` path independently rejects registered sub-224-bit ECDHE names and curve aliases before applying an explicit `SSL_CTX` group list. This is a policy floor rather than a backend capability guarantee: OpenSSL may reject a 224-bit curve if that build does not implement it, while the adapter itself does not classify it as too weak. This ECDH rule does not disable finite-field FFDHE groups or unrelated PQC groups.

The server also validates the group selected by a peer in ServerHello or HelloRetryRequest against the local supported-group registry. A peer cannot bypass the minimum by sending a low-strength key share or selecting a low-strength retry group.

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

## Study Path

### Begin with protocol meaning

Use the TLS 1.2, TLS 1.3, and DTLS understanding examples to build a mental
model before tracing the production classes:

- `testcase_understand_tls12`
- `testcase_understand_tls13`
- `testcase_understand_dtls`

### Follow a complete handshake

The RFC 8448 examples provide concrete message sequences for simple 1-RTT,
HelloRetryRequest, resumed 0-RTT, client authentication, and compatibility
mode. Read the input values and transcript transitions alongside the
corresponding handshake messages.

### Construct individual protocol objects

The construction examples isolate record, handshake, and extension encoding
from live socket behavior:

- `testcase_construct_tls`
- `testcase_construct_dtls12_1`
- `testcase_construct_dtls12_2`
- `testcase_construct_dtls13`

### Explore negotiation and connection lifecycle

Use the focused testcase sources as worked examples of distinct concepts:
PSK identity/binder pairing, HRR continuity, 0-RTT eligibility, PQC group
selection, KeyUpdate, post-handshake authentication, and TLS 1.2
renegotiation. The useful question is what state changes and which later
message or record is interpreted differently.

### Connect the protocol to observed traffic

SSLKEYLOG material and PCAP/YAML examples help relate encrypted records to
the handshake state that produced their protection keys. A capture is an
observation of a particular exchange; replaying it helps study that input
sequence but does not, by itself, demonstrate a complete client/server
integration.

## Cross-Topic Observation

```text
handshake / protocol example
          │
          ▼
record and protection model
          │
          ▼
live or captured traffic
          │
          ├── PCAPNG: packet / record boundaries
          └── SSLKEYLOG: traffic-secret context
                       │
                       ▼
                 replay / inspection
```

TLS contributes handshake semantics and record protection. DTLS contributes
datagram record semantics. QUIC contributes packet, frame, and stream
interpretation. Keeping those observation boundaries separate prevents a
TLS record capture from being mistaken for a QUIC packet trace.

## Current Protocol Boundaries

The current source includes TLS 1.2 and TLS 1.3 handshake/protection paths and
DTLS 1.2/1.3 processing. TLS 1.3 resumption, ordinary external PSKs, and RFC
9258 imported PSKs are separate credential paths. Imported PSKs use the
TLS/DTLS 1.3 imported-PSK binder flow; imported-PSK use with 0-RTT or QUIC
runtime integration is outside the current scope.

PQC and hybrid groups participate in TLS 1.3 group and key-share negotiation.
KeyUpdate is a TLS 1.3 stream-session transition; DTLS and QUIC have distinct
key-update lifecycles. Post-handshake authentication and TLS 1.2 renegotiation
also remain separate mechanisms with different protocol state transitions.

For QUIC, TLS supplies handshake messages and key-schedule material, while
QUIC owns packet protection and transport state. TLS records are not used
inside QUIC. The HTTP/3 server integration boundary is described separately
in [HTTP/3](../http3/README.md) and [HTTP Server](../http_server/README.md).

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
┌──────────────────────────────────────────────────┐
│ hotplace study                                   │
│ Edition 2 · Revision 1165                        │
│ Source base : Revision 1165                      │
│ Documented with GPT-6                            │
│ — source structure, implementation & tests       │
└──────────────────────────────────────────────────┘
```
