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
Trial loopback TCP ── OpenSSL external-PSK peer
      │
      ▼
OpenSSL type-33 diagnostic ── TLS 1.2 loopback TCP
      │
      ▼
Trial ALPN selection ── HTTP applet ALPN mismatch
```

The negotiation group has its own ordered subgroups:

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
| TLS 1.2 cipher-suite eligibility and preference | [negotiation selection](negotiation/testcase_gpt_negotiation_selection.cpp) | Default ClientHello ordering (without changing TLS 1.3 order), RFC 9325 server preference, CBC eligibility only with EtM, AEAD fallback / CBC-only rejection, ServerHello EtM echo, signature-compatible RSA/ECDSA selection, current-offer validation, and RFC 10015 Table 4 static RSA / RSA_PSK exclusion for TLS 1.2 and DTLS 1.2 |
| ChangeCipherSpec compatibility | [CCS phase tests](handshake/testcase_gpt_ccs.cpp) | TLS 1.2 directional key transition, TLS 1.3 stream compatibility window, and DTLS 1.3 rejection of TLS compatibility CCS serialization |
| ClientHello version boundary | [version negotiation](negotiation/testcase_gpt_negotiation_versions.cpp) | RFC 8996 rejection of deprecated ClientHello legacy_version with or without supported_versions, plus the independent 0x03xx record-version exception |
| ClientHello extension parsing | [extension negotiation](negotiation/testcase_gpt_negotiation_extensions.cpp) | Extension-offer capture (including the exact ALPN ProtocolNameList), ServerHello / EncryptedExtensions response validation, client rejection of unsolicited, unoffered, zero-length/truncated, or multi-entry ALPN selections with fatal `illegal_parameter`, and malformed ClientHello ALPN ProtocolNameList rejection with fatal `decode_error` for TLS 1.2 and TLS 1.3 |
| CertificateVerify | [CertificateVerify validation](certificate/testcase_gpt_certificate_verify.cpp) | TLS 1.2 / 1.3 scheme eligibility, handshake-state boundary, signature verification, and fatal-alert behavior |
| Server certificate policy | [server certificate selection](certificate/testcase_gpt_server_certificate.cpp) | RSA key-strength boundary, credential/key-type selection, certificate-signature policy, issuer-verified chains, root omission, and client/PHA identity selection |
| TLS 1.3 PHA identity | [PHA response](post_handshake/testcase_gpt_post_handshake_auth.cpp), [PHA composer](post_handshake/testcase_gpt_post_handshake_auth_composer.cpp), [PHA request policy](post_handshake/testcase_gpt_post_handshake_auth_request.cpp) | Request-context correlation, per-request signature policy, identity pinning across Certificate / CertificateVerify, empty-certificate decline, and fatal-alert handling when a CertificateRequest extension writer fails |
| TLS 1.2 signature policy | [TLS 1.2 signature algorithms](certificate/testcase_gpt_signature_algorithms_tls12.cpp) | Signature-algorithm negotiation |
| Handshake protection | [handshake protection](handshake/testcase_gpt_handshake_protection.cpp) | Protected handshake boundary and failure handling |
| Record sequence | [record sequence](record/testcase_gpt_record_sequence.cpp) | Directional sequence state and exhaustion |
| Ticket validation | [TLS 1.3 ticket validation](post_handshake/testcase_gpt_session_ticket_tls13_validation.cpp) | Ticket fields, lifetime and resumption prerequisites |
| KeyUpdate | [KeyUpdate flow](post_handshake/testcase_gpt_key_update_flow.cpp) | Directional traffic-secret transition |
| Network Session adapter | [TLS Adapter](transport/testcase_gpt_network_session_adapter.cpp) | Send queue, adapter preparation and close-after-flush |
| HTTP server/client interoperability | [Cross-backend HTTP](interoperability/testcase_gpt_http_server_client_cross_interop.cpp) | HTTP/1.1 request and parsed response across OpenSSL/Trial in both directions |
| Server ALPN selection | [TLS backend cross-interoperability](interoperability/testcase_gpt_tls_backend_cross_interop.cpp), [HTTP applet ALPN](interoperability/testcase_gpt_http_server_client_cross_interop.cpp) | TLS 1.2/1.3 strict and no-strict negotiation, empty-policy rejection, exact opaque-identifier matching, 1–255-byte configuration bounds, peer-observed fatal `no_application_protocol`, and HTTP mismatch rejection before request dispatch |
| OCSP stapling / extension writer failure | [TLS backend cross-interoperability](interoperability/testcase_gpt_tls_backend_cross_interop.cpp) | TLS 1.2 CertificateStatus and TLS 1.3 leaf CertificateEntry response placement, DER-valid OCSP transport fixture, and OpenSSL-observed fatal alert on extension serialization failure |
| Trial loopback | [TLS loopback](transport/testcase_gpt_loopback_tcp.cpp) | Handshake, application data and connection lifecycle |
| OpenSSL peer | [external PSK](negotiation/testcase_gpt_openssl_external_psk.cpp) | External-PSK selection and certificate fallback |
| HelloRetryRequest | [HRR PSK binder](key_schedule/testcase_gpt_psk_hrr_binder.cpp), [HRR suite continuity](key_schedule/testcase_gpt_psk_hrr_suite.cpp) | Transcript transformation, binder validation and selected-hash continuity |
| Early data | [early-data dispatcher](handshake/testcase_gpt_early_data.cpp), [buffering](handshake/testcase_gpt_early_data_buffer.cpp) | 0-RTT offer/acceptance, EndOfEarlyData and bounded buffering |
| TLS 1.2 renegotiation | [renegotiation dispatcher](renegotiation/testcase_gpt_renegotiation.cpp), [loopback integration](renegotiation/testcase_gpt_loopback_tcp_tls12_renegotiation.cpp) | RFC 5746 signaling, policy, composer and live-socket lifecycle |
| TLS 1.2 tickets | [SessionTicket dispatcher](post_handshake/testcase_gpt_session_ticket.cpp) | Ticket negotiation, abbreviated resumption and failed-Finished rollback |
| Record limits and fragmentation | [record limits](record/testcase_gpt_record_limits.cpp), [fragmentation](record/testcase_gpt_record_fragmentation.cpp) | Negotiated bounds, multi-record messages and interleaving rejection |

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

The default TLS 1.2 ClientHello ordering test is separate from server-side preference tests; it also asserts that TLS 1.3 cipher-suite order is unchanged. The RFC 10015 regression enumerates Table 4 codepoints through TLS 1.2 and DTLS 1.2 ClientHello writers and final ServerHello writers, including direct protection-state setup. It retains ECDHE_RSA as a valid ephemeral key-exchange suite. This is specifically the Table 4 static RSA / RSA_PSK boundary; it does not claim coverage of the separate RFC 10015 Tables 2 and 5.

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
