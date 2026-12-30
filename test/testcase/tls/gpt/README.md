# TLS GPT Testcase Study Guide

```text
hotplace source tree
Edition 2 · Revision 1164
Source base : Revision 1164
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
| TLS 1.2 server cipher-suite selection | [negotiation selection](negotiation/testcase_gpt_negotiation_selection.cpp) | RFC 9325 preference, AES-256 strength, offered-suite boundary, and signature-compatible RSA/ECDSA selection |
| ClientHello version boundary | [version negotiation](negotiation/testcase_gpt_negotiation_versions.cpp) | RFC 8996 rejection of deprecated ClientHello legacy_version with or without supported_versions, plus the independent 0x03xx record-version exception |
| CertificateVerify | [certificate verification](certificate/testcase_gpt_certificate_verify.cpp) | Signature scheme and certificate verification |
| TLS 1.3 PHA identity | [PHA response](post_handshake/testcase_gpt_post_handshake_auth.cpp), [PHA composer](post_handshake/testcase_gpt_post_handshake_auth_composer.cpp), [PHA request policy](post_handshake/testcase_gpt_post_handshake_auth_request.cpp) | Request-context correlation, per-request signature policy, identity pinning across Certificate / CertificateVerify, and empty-certificate decline |
| Server certificate chain | [certificate verification](certificate/testcase_gpt_certificate_verify.cpp) | Issuer-signature verification, chain ordering, root omission and incomplete/ambiguous path rejection |
| TLS 1.2 signature policy | [TLS 1.2 signature algorithms](certificate/testcase_gpt_signature_algorithms_tls12.cpp) | Signature-algorithm negotiation |
| Handshake protection | [handshake protection](handshake/testcase_gpt_handshake_protection.cpp) | Protected handshake boundary and failure handling |
| Record sequence | [record sequence](record/testcase_gpt_record_sequence.cpp) | Directional sequence state and exhaustion |
| Ticket validation | [TLS 1.3 ticket validation](post_handshake/testcase_gpt_session_ticket_tls13_validation.cpp) | Ticket fields, lifetime and resumption prerequisites |
| KeyUpdate | [KeyUpdate flow](post_handshake/testcase_gpt_key_update_flow.cpp) | Directional traffic-secret transition |
| Network Session adapter | [TLS Adapter](transport/testcase_gpt_network_session_adapter.cpp) | Send queue, adapter preparation and close-after-flush |
| HTTP server/client interoperability | [Cross-backend HTTP](interoperability/testcase_gpt_http_server_client_cross_interop.cpp) | HTTP/1.1 request and parsed response across OpenSSL/Trial in both directions |
| Trial loopback | [TLS loopback](transport/testcase_gpt_loopback_tcp.cpp) | Handshake, application data and connection lifecycle |
| OpenSSL peer | [external PSK](negotiation/testcase_gpt_openssl_external_psk.cpp) | External-PSK selection and certificate fallback |
| HelloRetryRequest | [HRR PSK binder](key_schedule/testcase_gpt_psk_hrr_binder.cpp), [HRR suite continuity](key_schedule/testcase_gpt_psk_hrr_suite.cpp) | Transcript transformation, binder validation and selected-hash continuity |
| Early data | [early-data dispatcher](handshake/testcase_gpt_early_data.cpp), [buffering](handshake/testcase_gpt_early_data_buffer.cpp) | 0-RTT offer/acceptance, EndOfEarlyData and bounded buffering |
| TLS 1.2 renegotiation | [renegotiation dispatcher](renegotiation/testcase_gpt_renegotiation.cpp), [loopback integration](renegotiation/testcase_gpt_loopback_tcp_tls12_renegotiation.cpp) | RFC 5746 signaling, policy, composer and live-socket lifecycle |
| TLS 1.2 tickets | [SessionTicket dispatcher](post_handshake/testcase_gpt_session_ticket.cpp) | Ticket negotiation, abbreviated resumption and failed-Finished rollback |
| Record limits and fragmentation | [record limits](record/testcase_gpt_record_limits.cpp), [fragmentation](record/testcase_gpt_record_fragmentation.cpp) | Negotiated bounds, multi-record messages and interleaving rejection |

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
| `certificate/` | Certificate messages and signature policy |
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
