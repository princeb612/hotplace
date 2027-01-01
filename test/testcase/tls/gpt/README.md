# TLS GPT Testcase Study Guide

```text
hotplace source tree
Edition 2 · Revision 1165
Source base : Revision 1165
Documented with GPT-6
— TLS GPT scenario structure and study paths
```

The GPT cases are independent protocol and transport scenarios. Their dispatcher order is a convenient study path, not a dependency chain.

## Dispatch

`testcase_gpt.cpp` measures these groups in order:

```text
Negotiation ── Certificate ── TLS 1.2 signature policy
      │
      ▼
EMS ── ClientKeyExchange
      │
      ▼
CCS ── Record sequence ── Handshake protection ── Record
      │
      ▼
Finished ── Session retention ── Post-handshake authentication
      │
      ▼
KeyUpdate
      │
      ▼
SessionTicket ── TLS 1.3 ticket ── Ticket age
      │
      ▼
PSK ── Binder ── HelloRetryRequest ── HRR suite/binder ── PSK offer
      │
      ▼
Early data ── Early-data buffering ── TLS 1.2 renegotiation
      │
      ▼
Secure Prosumer ── Network Session TLS Adapter
      │
      ▼
Server-socket adapter lifecycle
      │
      ▼
TLS backend cross-interoperability
      │
      ▼
HTTP server/client cross-interoperability
      │
      ▼
HTTP server-builder applet integration
      │
      ▼
Trial loopback TCP ── OpenSSL external-PSK peer
      │
      ▼
OpenSSL type-33 diagnostic ── TLS 1.2 loopback TCP
```

The two HTTP integration measurements are separate functions in the same source file: `testcase_gpt_http_server_client_cross_interop()` exercises OpenSSL/Trial HTTP exchanges, while `testcase_gpt_http_server_builder_applet_interop()` reproduces the `httpserver1` builder/listener/callback/adapter configuration. The server-socket adapter lifecycle group is intentionally narrower and does not start a listener or accept clients. ALPN policy and mismatch assertions are exercised inside the interoperability groups; they are not separate top-level dispatcher groups.

The negotiation group has its own ordered subgroups:

The dispatcher validates the ClientHello vectors and the pre-selection `supported_versions` offer first. Selection, key-share validation, and PQC preference follow; a second version pass then checks the selected version, legacy fallback, and downgrade behavior before handshake-message ordering and asynchronous status/composer cases. The two version passes are intentional: one validates the peer's offer, the other validates the result of negotiation.

```text
ClientHello vectors / version offers
             │
             ▼
selection ── key share ── PQC preference
             │
             ▼
version checks ── ClientHello legacy_version / record version ── handshake order ── negotiation status
```

The TLS testcase entry point loads the `root-*.crt` fixtures into the TLS advisor's certificate collection before registering the server identities. Root certificates use distinct `TLS-ROOT-*` key identifiers and signature usage; root private keys are not loaded. OpenSSL 3.5 or later additionally loads the ML-DSA and SLH-DSA root fixtures. The live TLS 1.3 loopback group covers lightweight-session behavior, Network Server integration, post-handshake authentication, Finished failures, and fatal-alert delivery. The HTTPS client integration also receives a close-delimited HTTP response from an OpenSSL TLS peer that sends `close_notify`; the client must treat that authenticated TLS shutdown as HTTP EOF and return the complete body. OpenSSL external-PSK cases use an independent peer; the type-33 case is an unsupported-peer diagnostic, not a positive interoperability result.

## Protocol path

```text
wire bytes
    │
    ▼
TLS record framing / protection
    │
    ▼
handshake message decoding
    │
    ▼
negotiation and peer-policy decisions
    │
    ▼
key schedule / directional traffic state
    │
    ▼
Finished, tickets, PSK, KeyUpdate, PHA
    │
    ▼
Secure Prosumer / TLS Adapter
    │
    ▼
loopback transport or independent peer
    │
    ▼
observable bytes, state, alerts and lifecycle
```

Each boundary answers a different question: decoding does not establish negotiation correctness; handshake completion does not establish post-handshake behavior; and a socket exchange covers only the path it exercises.

## Representative scenarios

| Topic | Source | What to follow |
|---|---|---|
| Negotiation and group choice | [negotiation groups](negotiation/testcase_gpt_negotiation_groups.cpp) | Version eligibility, local preference, PQC selection and fallback |
| Key-share validation | [key-share negotiation](negotiation/testcase_gpt_negotiation_key_share.cpp) | RFC 9325 ECDH strength floor, missing private material, invalid EC/FFDHE peer values, all-zero XDH secret rejection, and passive hybrid ServerHello parsing |
| TLS 1.2 cipher-suite eligibility and preference | [negotiation selection](negotiation/testcase_gpt_negotiation_selection.cpp) | Default ClientHello ordering (without changing TLS 1.3 order), RFC 9325 server preference, CBC eligibility only with EtM, AEAD fallback / CBC-only rejection, ServerHello EtM echo, signature-compatible RSA/ECDSA selection, current-offer validation, and RFC 10015 Table 4 static RSA / RSA_PSK exclusion for TLS 1.2 and DTLS 1.2 |
| ChangeCipherSpec compatibility | [CCS phase tests](handshake/testcase_gpt_ccs.cpp) | TLS 1.2 directional key transition, TLS 1.3 stream compatibility window, and DTLS 1.3 rejection of TLS compatibility CCS serialization |
| ClientHello version boundary | [version negotiation](negotiation/testcase_gpt_negotiation_versions.cpp) | supported_versions vector framing, legacy fallback, deprecated-version rejection, downgrade sentinel, and the independent 0x03xx record-version exception |
| ClientHello extension parsing | [extension negotiation](negotiation/testcase_gpt_negotiation_extensions.cpp) | Extension-offer capture (including the exact ALPN ProtocolNameList), ServerHello / EncryptedExtensions response validation, client rejection of unsolicited, unoffered, zero-length/truncated, or multi-entry ALPN selections with fatal `illegal_parameter`, and malformed ClientHello ALPN ProtocolNameList rejection with fatal `decode_error` for TLS 1.2 and TLS 1.3 |
| CertificateVerify | [CertificateVerify validation](certificate/testcase_gpt_certificate_verify.cpp) | TLS 1.2 / 1.3 scheme eligibility, handshake-state boundary, signature verification, and fatal-alert behavior |
| Main-handshake CertificateRequest | [Certificate dispatcher](certificate/testcase_gpt_certificate.cpp) | TLS 1.3 signature offers, PSK-selected versus declined authentication, CertificateRequest direction and handshake-state gates, and TLS 1.2 compatibility rejection |
| Handshake-message ordering | [negotiation handshake order](negotiation/testcase_gpt_negotiation_handshake_order.cpp) | TLS 1.2 / 1.3 and DTLS 1.2 server-flight ordering, HRR-aware EncryptedExtensions gating, direction checks, and pre-ServerHello rejection |
| TLS 1.2 fixed-DH client-certificate policy | [Client certificate types](certificate/testcase_gpt_tls12_client_certificate_types.cpp) | TLS 1.2 / DTLS 1.2 rejection of DH and ECDH-only client leaf certificates at reader/writer boundaries, with an ECDSA signing positive control |
| Server certificate policy | [server certificate selection](certificate/testcase_gpt_server_certificate.cpp) | RSA key-strength boundary, credential/key-type selection, certificate-signature policy, issuer-verified chains, root omission, and client/PHA identity selection |
| TLS 1.3 PHA identity | [PHA response](post_handshake/testcase_gpt_post_handshake_auth.cpp), [PHA composer](post_handshake/testcase_gpt_post_handshake_auth_composer.cpp), [PHA request policy](post_handshake/testcase_gpt_post_handshake_auth_request.cpp) | Request-context correlation, per-request signature policy, identity pinning across Certificate / CertificateVerify, empty-certificate decline, and fatal-alert handling when a CertificateRequest extension writer fails |
| TLS 1.2 signature policy | [TLS 1.2 signature algorithms](certificate/testcase_gpt_signature_algorithms_tls12.cpp) | Signature-algorithm negotiation |
| Handshake protection | [handshake protection](handshake/testcase_gpt_handshake_protection.cpp) | Protected handshake boundary and failure handling |
| Finished verification and epoch transition | [Finished dispatcher](handshake/testcase_gpt_finished.cpp) | Verify-data calculation and validation, directional prerequisites, record-sequence transition, application-epoch activation, PHA / PSK completion, and protected fatal-alert handling |
| Negotiation status and composer lifecycle | [negotiation status](negotiation/testcase_gpt_negotiation_status.cpp) | Sticky builder/composer errors, send/wait failures, complete-mask status waits, one-deadline timeout, fatal-terminal wakeup, and OCSP validator boundaries |
| Record sequence | [record sequence](record/testcase_gpt_record_sequence.cpp) | Directional sequence state and exhaustion |
| Ticket validation | [TLS 1.3 ticket validation](post_handshake/testcase_gpt_session_ticket_tls13_validation.cpp) | Ticket fields, lifetime and resumption prerequisites |
| Session secret retention | [Session-retention dispatcher](post_handshake/testcase_gpt_session.cpp) | Default full retention, TLS 1.3 transient-secret compaction, TLS 1.2 active record-material retention, and Trial builder versus direct-socket policy |
| KeyUpdate | [KeyUpdate flow](post_handshake/testcase_gpt_key_update_flow.cpp) | Directional traffic-secret transition |
| Network Session adapter | [TLS Adapter](transport/testcase_gpt_network_session_adapter.cpp) | Send queue, adapter preparation and close-after-flush |
| HTTP server/client interoperability | [Cross-backend HTTP](interoperability/testcase_gpt_http_server_client_cross_interop.cpp) | HTTP/1.1 request and parsed response across OpenSSL/Trial in both directions |
| Server ALPN selection | [TLS backend cross-interoperability](interoperability/testcase_gpt_tls_backend_cross_interop.cpp), [HTTP applet ALPN](interoperability/testcase_gpt_http_server_client_cross_interop.cpp) | TLS 1.2/1.3 strict and no-strict negotiation, empty-policy rejection, exact opaque-identifier matching, 1–255-byte configuration bounds, peer-observed fatal `no_application_protocol`, and HTTP mismatch rejection before request dispatch |
| OCSP stapling / extension writer failure | [TLS backend cross-interoperability](interoperability/testcase_gpt_tls_backend_cross_interop.cpp) | TLS 1.2 CertificateStatus and TLS 1.3 leaf CertificateEntry response placement, DER-valid OCSP transport fixture, and OpenSSL-observed fatal alert on extension serialization failure |
| Trial loopback | [TLS loopback](transport/testcase_gpt_loopback_tcp.cpp) | Handshake, application data and connection lifecycle |
| OpenSSL peer | [external PSK](negotiation/testcase_gpt_openssl_external_psk.cpp) | External-PSK selection and certificate fallback |
| PSK offer eligibility | [PSK offer dispatcher](negotiation/testcase_gpt_psk_offer.cpp) | Fresh resumption-session state, ticket/hash filtering after HRR, early-data eligibility, key-exchange-mode requirements, PSK decline fallback, and SNI ticket binding |
| HelloRetryRequest | [HRR PSK binder](key_schedule/testcase_gpt_psk_hrr_binder.cpp), [HRR suite continuity](key_schedule/testcase_gpt_psk_hrr_suite.cpp) | Transcript transformation, binder validation and selected-hash continuity |
| Early data | [early-data dispatcher](handshake/testcase_gpt_early_data.cpp), [buffering](handshake/testcase_gpt_early_data_buffer.cpp) | 0-RTT offer/acceptance, EndOfEarlyData and bounded buffering |
| TLS 1.2 renegotiation | [renegotiation dispatcher](renegotiation/testcase_gpt_renegotiation.cpp), [loopback integration](renegotiation/testcase_gpt_loopback_tcp_tls12_renegotiation.cpp) | RFC 5746 signaling, policy, composer and live-socket lifecycle |
| TLS 1.2 tickets | [SessionTicket dispatcher](post_handshake/testcase_gpt_session_ticket.cpp) | Ticket negotiation, abbreviated resumption and failed-Finished rollback |
| Record limits and fragmentation | [record limits](record/testcase_gpt_record_limits.cpp), [fragmentation](record/testcase_gpt_record_fragmentation.cpp) | Negotiated bounds, multi-record messages and interleaving rejection |

The three early-data layers intentionally cover different state owners. `handshake/testcase_gpt_early_data.cpp` tests protocol offer/acceptance, EndOfEarlyData ordering, and handshake protection transitions. `handshake/testcase_gpt_early_data_buffer.cpp` tests in-flight record buffering, HRR carry-over, rejected 0-RTT trial decryption, and discard budgets. `post_handshake/testcase_gpt_session_ticket_tls13_early_data.cpp` tests per-ticket `max_early_data_size` issuance/caching and ticket-backed resumption. The overlap is deliberate: one layer validates the handshake decision, another the record-stream consequences, and the third the ticket permission that authorizes a future connection's 0-RTT data.

### ChangeCipherSpec: TLS compatibility versus DTLS 1.3

TLS 1.3 over a reliable stream may carry a compatibility ChangeCipherSpec record during the permitted handshake window. It is ignored: it does not activate protection or reset the TLS 1.3 record sequence. DTLS 1.3 does not use this compatibility record and MUST NOT send ChangeCipherSpec (RFC 9147 §5).

```text
TLS 1.3 / TCP
  compatibility CCS
       |
       v
  permitted handshake window
       |
       +--> consume and ignore
       +--> preserve TLS 1.3 protection and sequence state

DTLS 1.3
  attempted compatibility CCS
       |
       v
  DTLS 1.3 record builder
       |
       +--> unsupported record type
       +--> serialization rejected
       +--> no CCS wire bytes
```

The focused CCS group keeps these rules separate. Its TLS cases cover the compatibility window, HelloRetryRequest, malformed bodies, fragment boundaries, and the TLS 1.2 key transition. The DTLS 1.3 case exercises the record-builder exclusion directly and verifies that serialization emits no bytes. It is a record-construction guard test, not a claim of a complete DTLS 1.3 handshake interoperability test; the independent DTLS 1.3 construction vectors remain in `testcase_construct_dtls13.cpp`.

### Negotiation, ALPN, and extension-writer boundaries

TLS 1.2 cipher-suite selection is a sequence of filters, not a direct choice from the peer's list. The ClientHello offer is interpreted together with the negotiated version, authentication identity, signature schemes, and record-protection extensions. The tests keep client offer order, server preference, and final ServerHello validation separate:

```text
ClientHello
  |
  +-- protocol version (TLS 1.2 / DTLS 1.2)
  +-- cipher-suite offer
  +-- signature_algorithms
  +-- encrypt_then_mac
          |
          v
candidate eligibility
  |
  +-- compatible key type and signature scheme
  +-- CBC requires EtM; otherwise use an eligible AEAD suite
  +-- exclude RFC 10015 Table 4 static RSA / RSA_PSK suites
          |
          v
server preference and selected suite
          |
          v
ServerHello
  +-- selected suite must be in this ClientHello offer
  +-- failed serialization emits no partial ServerHello
```

The default TLS 1.2 ClientHello ordering test is separate from server-side preference tests; it also asserts that TLS 1.3 cipher-suite order is unchanged. The RFC 10015 regression enumerates Table 4 codepoints through TLS 1.2 and DTLS 1.2 ClientHello writers and final ServerHello writers, including direct protection-state setup. It retains ECDHE_RSA as a valid ephemeral key-exchange suite. This is specifically the Table 4 static RSA / RSA_PSK boundary; it does not claim coverage of the separate RFC 10015 Tables 2 and 5. The Table 5 client-certificate regression separately rejects DH public keys and EC keyAgreement-only leaf certificates at the TLS 1.2 / DTLS 1.2 client Certificate writer and server Certificate reader. ECDSA signing credentials remain a positive control. TLS/DTLS 1.2 CertificateRequest is still dispatched as unknown; this test does not claim a TLS 1.2 CertificateRequest codec or full client-authentication interoperability.

ALPN has two independent validation directions:

```text
ClientHello ProtocolNameList
          |
          v
server policy: exact opaque identifier match
          |
          +-- TLS 1.2 ServerHello / TLS 1.3 EncryptedExtensions
          |
          v
client validates the selected protocol
          |
          +-- exactly one protocol, present in its offer
          +-- invalid selection -> fatal illegal_parameter
          +-- malformed ProtocolNameList -> fatal decode_error
```

The client-side parser cases use production-generated valid extension bytes and mutate only the ProtocolName length for malformed inputs. The OpenSSL peer cases observe server-side selection and fatal alerts for both TLS 1.2 and TLS 1.3, including strict and no-strict policy behavior. The two directions are intentionally kept distinct: a server choosing a protocol does not replace the client's obligation to validate the response.

OCSP and extension-writer failures are exercised at the wire/peer boundary:

```text
Client status_request
        |
        v
server's local OCSP response
        |
        +-- TLS 1.2 CertificateStatus
        +-- TLS 1.3 leaf CertificateEntry
        |
        v
OpenSSL peer observes the exact DER response

extension writer failure
        |
        +-- CertificateEntry extension
        +-- PHA CertificateRequest extension
        |
        v
no partial handshake message
        |
        v
fatal internal_error delivered to the peer
```

The OCSP interoperability fixture verifies DER transport and byte preservation, not application-level OCSP certificate-status policy. The PHA composer case additionally verifies that a failed CertificateRequest is not registered as pending and that record protection remains available until the protected fatal alert is flushed.

### Certificate selection and CertificateVerify

The certificate tests keep three independent policy questions visible:

- `signature_algorithms` constrains the signature used by CertificateVerify.
- `signature_algorithms_cert` constrains signatures on certificates in the presented chain.
- Credential selection must match the selected scheme to the actual key type and certificate identity; the emitted Certificate and CertificateVerify must use the same selected identity.

```text
ClientHello / CertificateRequest offers
          |
          +-- signature_algorithms
          |          |
          |          v
          |   CertificateVerify scheme
          |
          +-- signature_algorithms_cert
                     |
                     v
             certificate-chain signatures

registered credentials
          |
          v
 filter by KID / usage / key type
          |
          v
 select compatible leaf + private key + scheme
          |
          +------> Certificate
          |
          +------> CertificateVerify
                    (same pinned identity)
```

The server-certificate identity scenario intentionally exercises the process-wide TLS advisor credential registry initialized by the TLS testcase entry point. It reloads the same ECDSA identity to check same-KID/NID replacement without duplicating the registration, then checks that other key-type registrations remain available. The other certificate and CertificateVerify scenarios use fresh Sessions and local key material. The chain-policy scenario separately checks issuer validation, peer-chain retention, empty-certificate clearing, and request-scoped client/PHA identity selection.

TLS 1.3 PHA is intentionally split by responsibility: request validation and policy registration, Certificate response/context handling, and complete response composition are separate test files. A request context selects one pending exchange; the client identity chosen for that exchange is reused by its Certificate and CertificateVerify messages. The tests use fresh Sessions and request contexts so one PHA exchange does not supply state to another.

The main-handshake `CertificateRequest` cases in `certificate/testcase_gpt_certificate.cpp` are a separate boundary from PHA. They validate whether the message is legal in the current handshake direction and state, how TLS 1.3 PSK selection or decline affects certificate authentication, and why TLS 1.2 compatibility does not imply that this TLS 1.3 message is a TLS 1.2 CertificateRequest codec. PHA request-context correlation and response composition belong to the post-handshake dispatchers instead.

### Finished verification and session-secret retention

Finished is the handshake transcript-authentication boundary, not merely the final message parser. The dispatcher checks the selected cipher suite and directional prerequisites before validating verify_data; successful processing also commits the appropriate handshake status, record sequence, and application-protection epoch. The TLS 1.3 PHA and PSK paths have distinct prerequisites, while TLS 1.2 abbreviated resumption must not activate a replacement ticket until the peer's Finished has been authenticated.

```text
handshake transcript + negotiated hash
                 |
                 v
          Finished verify_data
                 |
          +------+------+
          |             |
          v             v
       valid          invalid
          |             |
          v             v
 commit handshake    reject / retire
 status and epoch    with protocol alert
          |
          v
 application traffic protection
```

The focused Finished dispatcher combines unit-level calculation and state checks with record-boundary integration. Its TLS 1.2 negative cases verify that failed full or abbreviated-handshake Finished messages do not activate pending ticket renewals; an older confirmed ticket remains available. The TLS 1.3 failure cases additionally check the protected fatal-alert direction. These assertions establish protocol state and alert behavior, not a complete independent-peer interoperability result.

Session retention is a separate lifecycle policy applied after handshake completion. The default Session keeps its full secret history; opt-in lightweight retention removes transient TLS 1.3 secrets while preserving application traffic, exporter, and resumption material, whereas TLS 1.2 keeps its master secret and active directional record keys/IVs. The Trial `server_socket_builder` enables lightweight retention for accepted sessions, but directly constructed Trial sockets retain the default opt-out. This is a builder policy distinction, not a protocol-version negotiation result.

### TLS 1.3 PSK binder and HelloRetryRequest transcript

The PSK binder authenticates a transcript prefix, not the complete ClientHello containing the binder itself. Before HRR, the binder input ends immediately before the binders vector. After HRR, RFC 8446 replaces ClientHello1 with a synthetic `message_hash` handshake message and includes the HRR before the truncated ClientHello2:

```text
Initial PSK binder
  truncated ClientHello1
           |
           v
       binder hash

After HelloRetryRequest
  message_hash(Hash(ClientHello1))
           |
           v
  HelloRetryRequest
           |
           v
  truncated ClientHello2
           |
           v
       binder hash
```

The tests separate four concerns:

- `testcase_gpt_psk_binder.cpp`: RFC 8448 known-answer values, binder input boundaries, and client serialization.
- `testcase_gpt_psk_hrr_binder_transcript.cpp`: synthetic transcript construction, independent digest calculation, mutation of each transcript component, and preservation of the live transcript.
- `testcase_gpt_psk_hrr_binder_flow.cpp`: integrated ClientHello1 → HRR → ClientHello2 flow, including the zero-PSK fallback path.
- `testcase_gpt_psk_hrr_suite.cpp`: compatibility between the selected cipher-suite hash and cached PSK candidates through the final ServerHello.

The HRR binder flow is split by responsibility rather than by independent top-level dispatch. `testcase_gpt_psk_hrr_binder_flow.cpp` first runs the transcript-hash switch and zero-PSK fallback cases, then enters `testcase_gpt_psk_hrr_binder_flow_selection.cpp`. That integrated selection scenario delegates independent binder reconstruction to `..._validation.cpp`, cached-PSK fallback checks to `..._fallbacks.cpp`, and pre-/post-selection protocol rejection cases to `..._rejections.cpp`. The latter files are helpers called by the integrated scenario; they are not additional top-level `testcase_gpt()` groups. This keeps the captured ClientHello1/HRR/ClientHello2 exchange shared across related assertions without duplicating setup.

The integrated flow also checks the distinction between provisional PSK state and a committed selection. An invalid binder or out-of-range `selected_identity` must fail with the appropriate fatal alert and clear provisional secrets and ticket metadata. A ServerHello that declines PSK instead establishes the zero-PSK key schedule; it must not accidentally retain an unused cached PSK. These are separate failure and fallback paths, not interchangeable ways to test binder correctness.

### TLS and DTLS record boundaries

The record tests are easiest to read as several independent boundaries. A record-size check is not a cryptographic check; a successful AEAD operation does not by itself establish that the handshake stream is correctly reassembled; and a successful record build does not establish that the transport accepted the bytes.

For TLS over TCP, the outbound path is:

```text
handshake / application content
             |
             v
  handshake-message fragmentation
  (when a protected message exceeds
   the peer's record_size_limit)
             |
             v
  TLSInnerPlaintext / record framing
             |
             v
  directional protection + sequence
             |
             v
       serialized TLS record
             |
             v
        transport callback
```

The receive path has the corresponding boundaries in reverse: the stream reader first needs a complete record, then validates the record size and protection, then publishes plaintext to the handshake/application consumer. TCP read boundaries are not TLS record boundaries: one record may arrive over multiple reads, and several records may arrive in one read. The transport tests deliberately cover both cases.

The record directory separates the following questions:

- `testcase_gpt_record_limits.cpp`: protocol plaintext/ciphertext ceilings and negotiated `record_size_limit`. Exact-limit acceptance and one-byte-over rejection are checked before publication or encryption; TLS 1.3 counts the inner content-type byte in the protected plaintext limit.
- `testcase_gpt_record_protection.cpp`: TLS 1.2 directional CCS activation and sequence reset, TLS 1.3 inner-plaintext decoding, truncated nonce/tag handling, and per-key AEAD record/byte budgets. These are protection-state tests, not transport-framing tests.
- `testcase_gpt_record_sequence.cpp`: TLS 1.2 directional sequence reserve and no-wrap behavior, including the terminal session behavior when record I/O can no longer proceed.
- `testcase_gpt_record_fragmentation.cpp`: protected TLS 1.3 Handshake fragmentation and PHA reassembly. Incomplete message prefixes are retained; an interleaved Application Data or Alert record is rejected rather than silently joined into the same handshake exchange.
- `testcase_gpt_record_transport.cpp`: callback failure propagation, coalesced records, and partial TCP input. A transport failure remains a transport failure; it must not be converted into a successful application-byte count.
- `testcase_gpt_record_dtls.cpp`: datagram-specific publication, PMTU/segment accounting, unified-header dispatch, and DTLS 1.3 ciphertext sample padding. DTLS record/datagram boundaries must not be inferred from the TLS-over-TCP stream cases.
- `testcase_gpt_record_cbc_mte.cpp`: TLS 1.2 CBC MtE padding and MAC validation, including optional timing-distribution diagnostics. The timing measurements are diagnostic only, not a correctness or constant-time proof.

A useful reading order is limits → protection → sequence → fragmentation → transport, then the DTLS-specific publisher cases. This order moves from the record's legal size, through its cryptographic state, to handshake-stream behavior and finally the socket boundary. CBC MtE is a separate TLS 1.2 protection branch.

### TLS 1.3 post-handshake state

Post-handshake messages are still part of the authenticated TLS connection. They are not a second handshake with independent connection state: KeyUpdate changes directional application traffic protection, NewSessionTicket creates resumption material, and PHA runs a request-scoped authentication exchange over the established connection.

```text
              completed TLS 1.3 handshake
                         |
             +-----------+-----------+
             |           |           |
             v           v           v
         KeyUpdate   NewSessionTicket  PHA
             |           |           |
             v           v           v
      directional     ticket/cache   request_context
      traffic secret  and lifetime   + certificate policy
      transition      + 0-RTT gate   + CertificateVerify
             |           |           |
             +-----------+-----------+
                         |
                         v
             connection remains active
       (unless a protocol or authentication
                 failure retires it)
```

The three branches have different state-commit rules:

- **KeyUpdate** is directional. The sender's requested update, peer response ordering, traffic-secret derivation, and activation of the next record-protection state are separate checkpoints. Invalid protected records and failed receive activation must not rotate the active key. PHA transcript state is preserved across KeyUpdate.
- **NewSessionTicket** is resumption state, not a live connection-key update. The TLS 1.3 dispatcher separates wire/metadata validation, cache and nonce behavior, Finished/lifecycle gates, and early-data allowance. TLS 1.2 SessionTicket negotiation and abbreviated resumption are covered by their own dispatcher and must not be conflated with TLS 1.3 ticket handling.
- **PHA** is a request-correlated authentication exchange. Each request context carries its own pending state and signature policy; Certificate, CertificateVerify, and Finished must complete in the required order. Empty-certificate decline, missing policy, invalid authentication, interleaved messages, and session reset exercise different lifecycle outcomes.

The focused dispatchers are useful entry points: `testcase_gpt_key_update.cpp` for KeyUpdate, `testcase_gpt_session_ticket_tls13.cpp` for TLS 1.3 tickets, `testcase_gpt_session_ticket.cpp` for TLS 1.2 tickets, and `testcase_gpt_post_handshake_auth.cpp` for PHA request/response composition. `testcase_gpt_finished_pha.cpp` adds the Finished prerequisite and failure-retention cases. The session-retention tests in `testcase_gpt_session.cpp` are related but answer a different question: which secrets remain available after handshake completion and which transient secrets may be compacted.

### TLS 1.2 renegotiation boundary

TLS 1.2 renegotiation is a legacy in-connection handshake transition governed by RFC 5746. It must be kept separate from TLS 1.3 post-handshake messages: KeyUpdate changes traffic keys, PHA performs request-scoped client authentication, and neither is TLS 1.2 renegotiation.

The focused renegotiation dispatcher follows the protocol gates before the integrated socket path:

```text
existing TLS 1.2 connection
          |
          v
secure-renegotiation signaling
(SCSV / renegotiation_info)
          |
          v
policy + prior-handshake binding
          |
          v
new ClientHello / HelloRequest
          |
          v
renegotiation handshake
          |
          v
directional CCS transition
          |
          v
new directional record protection
```

`testcase_gpt_renegotiation.cpp` covers the option and initiation policy, initial SCSV and HelloRequest signaling, RFC 5746 binding, composer refusal, client/server initiation, and the directional cipher-suite switch at CCS. It also asserts that the TLS 1.3 renegotiation option is ignored; this is not a TLS 1.3 renegotiation flow.

`testcase_gpt_loopback_tcp_tls12_renegotiation.cpp` is the separate live-connection layer. It checks that HelloRequest and the client's new ClientHello traverse the TCP consumer, that the new ClientHello offer replaces the prior offer, and that full server- or client-initiated renegotiation can complete before protected application data is delivered. Protocol-level tests and loopback tests therefore answer different questions: a correct RFC 5746 state transition does not alone prove the socket consumer drives it correctly.

### TLS transport and interoperability boundaries

The transport tests deliberately move outward from TLS state to observable socket behavior. A passing record or handshake unit test does not prove that queued plaintext, protected bytes, close notifications, and asynchronous socket callbacks are connected correctly.

```text
TLS protocol state
       |
       v
Record writer / reader
       |
       v
Secure Prosumer
  - plaintext queue
  - wakeup / terminal state
  - close and alert handling
       |
       v
TLS Network Session Adapter
  - FIFO send ownership
  - explicit flush continuation
  - receive-buffer lifetime
  - close-after-flush
       |
       v
Network Server / socket backend
       |
       v
loopback TCP peer or independent TLS peer
```

These layers have different test scopes:

- `testcase_gpt_secure_prosumer.cpp` checks the application-facing plaintext queue and terminal behavior: queued bytes remain ordered across partial reads, already queued data drains before disconnect, blocked readers are woken, and fatal alerts prevent later application data from escaping.
- `testcase_gpt_network_session_adapter.cpp` checks the TLS-owned adapter boundary: FIFO preservation, flush continuation, platform adapter preparation outside the Session reservation lock, receive-buffer ownership, cleartext input error propagation, and close-after-flush. It is not a complete handshake interoperability test.
- `testcase_gpt_loopback_tcp.cpp` is the TLS 1.3 integration dispatcher. Its groups cover lightweight-session application data, Network Server adapters, ticket/external-PSK/PHA exchanges, Finished failures, alerts, and session retirement over real loopback TCP connections.
- The focused `testcase_gpt_loopback_tcp_*.cpp` files distinguish successful protocol exchanges from failure delivery. For example, the PHA exchange tests cover authenticated response and explicit decline; the PHA failure tests corrupt CertificateVerify or Finished and verify protected fatal-alert delivery and session retirement. The ticket test uses a second, fresh TCP connection for resumption.
- `testcase_gpt_loopback_tcp_network_server.cpp` exercises the TLS adapters through the Network Server and HTTPS-facing paths, including raw-stream handoff after HTTP 101 and CONNECT. These cases verify that bytes buffered beyond the HTTP response are not lost when ownership passes to the application stream.

The interoperability directory adds two different comparisons:

- `testcase_gpt_tls_backend_cross_interop.cpp` swaps OpenSSL and Trial between server and client roles for TLS 1.3 loopback handshakes, application-data echo, and orderly teardown. This tests TLS backend compatibility in both directions.
- `testcase_gpt_http_server_client_cross_interop.cpp` performs the analogous cross-backend exercise at the HTTP/1.1-over-HTTPS level. It distinguishes TLS connection failure, empty HTTP response, bounded stall, and successful HTTP exchange; an HTTP failure must not automatically be diagnosed as a TLS handshake failure.
- `testcase_gpt_server_socket_adapter_lifecycle.cpp` is narrower: it checks server-socket adapter initialization and release for the HTTP server's ownership boundary. It intentionally does not start an HTTP server, listener, workers, or accepted clients.

A practical reading order is Secure Prosumer → Network Session Adapter → focused loopback success/failure cases → Network Server loopback → TLS backend cross-interoperability → HTTP server/client cross-interoperability. Keep protocol assertions, socket lifecycle assertions, and application-protocol assertions separate when diagnosing a failure.

## Scenario shape

Read each case from its input to the observable result:

```text
Scenario
   │  condition / protocol boundary
   ▼
Action
   │  input / message / state transition
   ▼
Expected result
   │  bytes / values / status / alert
   ▼
Assertions
```

A wire-byte comparison establishes an encoding result; a field comparison establishes decoded semantics; a status assertion establishes the status contract. A callback or diagnostic log alone does not establish an expected value.

## Ownership and lifetime

A scenario creates the Session and supporting fixtures it needs, drives one protocol path, checks the result, and releases its resources before the next independent case. Tests that change process-wide TLS group or cipher-suite policy use scoped guards to restore the prior effective policy. Tests that temporarily replace a certificate-key identifier use a scoped key collection guard to restore the previous entries. These guards keep policy and identity setup from leaking into later scenarios; a fresh Session alone would not isolate advisor or key-collection state.

```text
fresh Session + protocol inputs + transport fixture
                     │
                     ▼
              drive one scenario
                     │
                     ▼
            assert observable result
                     │
                     ▼
           finish workers / close resources
                     │
                     ▼
             next independent scenario
```

TLS identity, ticket, handshake, and transport fixtures belong under this TLS testcase tree. Network-generic and Plain transport scenarios belong to [Network Testcases](../../net/README.md).

## Directory map

| Directory | Protocol responsibility |
|---|---|
| `common/` | Shared wire helpers and Session fixtures |
| `negotiation/` | Versions, extensions, cipher suites, groups and key shares |
| `certificate/` | CertificateVerify, Certificate / CertificateRequest messages, server credential selection and chain policy |
| `handshake/` | Handshake transitions, Finished prerequisites and early data |
| `key_schedule/` | Key schedule, PSK binder and transcript calculations |
| `record/` | Record protection, sequence, DTLS and fragmentation |
| `post_handshake/` | Tickets, KeyUpdate, Finished and post-handshake authentication |
| `renegotiation/` | TLS 1.2 renegotiation |
| `transport/` | Secure Prosumer, TLS Adapter, loopback and independent peers |
| `interoperability/` | Server adapter ownership and cross-backend TLS / HTTP peers |

## Related material

- [TLS and DTLS Testcases](../README.md) — complete TLS testcase group and captured-vector inventories.
- [TLS GPT dispatcher](../testcase_gpt.cpp) — measured top-level group order.
- [TLS testcase entry point](../sample.cpp) — testcase registration and shared harness.
- [Network Testcases](../../net/README.md) — Network-generic and Plain transport scenarios.
