# TLS Testcase Study Map

This document is a **feature-oriented study guide** for the TLS testcases. It connects each protocol feature to the RFC clauses that define it, then points readers toward the testcase inventory and related study material.

The primary organization is by feature and protocol behavior, not by RFC number. A feature may be specified across several RFCs, and one RFC section may affect multiple features. RFC references are therefore attached to each feature as traceable normative anchors.

> A reference here identifies where to study a requirement. It does not claim that every requirement in that section is implemented or covered by a testcase. Use the internal RFC review records and the source-level testcase inventory to establish implementation and verification status.

## How to use this map

1. Start with the feature whose behavior you want to understand.
2. Read the listed RFC sections, including the referenced definitions and cross-references.
3. Follow the message or state transition in the flow sketch below.
4. Find the owning testcase source in [README.md](README.md), then inspect its scenario, action, and expected-result comments.
5. For normative coverage and current verification status, follow the linked RFC review and verification records. Do not infer coverage from a filename alone.

The recommended progression is from wire framing to handshake negotiation, key establishment, authentication, protected records, and post-handshake behavior. TLS 1.2 and DTLS are studied as related protocol variants after the TLS 1.3 path is understood.

## Protocol flow orientation

```mermaid
flowchart TD
    A[Transport input] --> B[TLS or DTLS record framing]
    B --> C[Handshake message framing]
    C --> D[ClientHello]
    D --> E[Version and extension negotiation]
    E --> F{Server response}
    F -->|parameters accepted| G[ServerHello]
    F -->|retry required| H[HelloRetryRequest]
    H --> I[ClientHello2]
    I --> E
    G --> J[Key schedule and traffic secrets]
    J --> K{Authentication path}
    K -->|certificate| L[Certificate and CertificateVerify]
    K -->|PSK| M[PSK selection and binder validation]
    L --> N[Finished]
    M --> N
    N --> O[Application traffic]
    O --> P[Post-handshake messages]
    D -. optional first flight .-> Q[0-RTT early data]
    Q --> G
```

This is a learning map, not a complete state-machine diagram. In particular, 0-RTT acceptance, HRR restrictions, PSK-only versus PSK-with-(EC)DHE, and DTLS record/handshake behavior have additional conditions in their respective RFC sections.

## Feature index

| Study order | Feature area | Questions to investigate | Primary RFC anchors |
|---:|---|---|---|
| 1 | Record framing and transport input | How are records delimited, bounded, fragmented, buffered, and rejected when malformed? | TLS 1.3: RFC 9846 §§5.1–5.5; legacy TLS 1.2 framing: RFC 5246 §6; DTLS: RFC 6347 §3, RFC 9147 §4 |
| 2 | Handshake message framing and progression | How are handshake messages encoded and sequenced? What changes between the initial ClientHello, HRR, and ClientHello2? | RFC 9846 §§4.1–4.7, especially §§4.2.2–4.2.4 |
| 3 | Version and extension negotiation | How are supported versions, groups, signature schemes, ALPN, and extension responses offered and selected? | RFC 9846 §§4.2–4.4, especially §4.3; RFC 6066; RFC 7301; RFC 7685 |
| 4 | Key exchange and key schedule | How are key shares selected, imported, validated, and converted into handshake/application traffic secrets? | RFC 9846 §§4.2.1–4.2.4, §§4.3.7–4.3.9, §§7.1–7.4 |
| 5 | PSK, tickets, resumption, and 0-RTT | How are identities, ticket ages, binders, selected_identity, early data, anti-replay, and ticket issuance handled? | RFC 9846 §§2.2–2.3, §§4.1, 4.3.9–4.3.11, §4.7.1, §7.1, §§8.1–8.3 |
| 6 | Certificate authentication | How are certificate chains, signature algorithms, CertificateVerify, and optional client authentication processed? | RFC 9846 §§4.3.3–4.3.6, §4.4.2, §§4.5.1–4.5.3, §4.7.2 |
| 7 | Record protection and content handling | When do keys become active? How are AEAD records, inner content types, sequence numbers, padding, and key-use limits handled? | RFC 9846 §§5.1–5.5, §§7.2–7.3; legacy TLS 1.2: RFC 5246 §§6.2–6.3 |
| 8 | Alerts and error handling | Which alert is required for each malformed message, negotiation failure, or record-protection failure? | RFC 9846 §6; legacy TLS 1.2: RFC 5246 §7.2 |
| 9 | Post-handshake and connection lifecycle | How are tickets, key updates, post-handshake authentication, shutdown, and state transitions handled? | RFC 9846 §§4.6–4.7, §5.5, §7.2 |
| 10 | TLS 1.2 compatibility and legacy behavior | How do cipher-suite negotiation, key exchange, Finished, EMS, renegotiation signaling, and legacy extensions differ? | RFC 9846 §1.4; historical TLS 1.2 baseline: RFC 5246; RFC 5746 |
| 11 | DTLS behavior | How do datagram records, handshake fragmentation/reassembly, retransmission, cookies, and epoch changes differ from TLS over TCP? | RFC 6347; RFC 9147 §§3–5 |
| 12 | Implementation and testcase infrastructure | How are fixtures built, global state isolated, negative cases asserted, and scenarios dispatched? | Project testcase conventions; use the source ownership table in [README.md](README.md) |

## Current normative baseline and historical references

[RFC 9846 — The Transport Layer Security (TLS) Protocol Version 1.3](https://datatracker.ietf.org/doc/html/rfc9846) was published in July 2026. It obsoletes RFC 8446 and RFC 5246, among other TLS specifications, and includes new and clarified requirements for TLS 1.2 implementations. It is therefore the current normative entry point for TLS 1.3 and the updated TLS requirements represented in this study map.

This distinction matters when reading existing hotplace code and older review records:

- **RFC 9846** is the current specification to consult for normative behavior.
- **RFC 8446** remains useful as the historical specification baseline against which much of the existing TLS 1.3 implementation and earlier testcase work was developed. It is superseded, not a separate current standard.
- **RFC 5246** remains useful when tracing TLS 1.2 wire behavior and legacy implementation paths, but is also obsoleted by RFC 9846.
- **RFC 7627** and **RFC 8422** are also obsoleted by RFC 9846. Treat references to them as historical context unless a separate protocol or implementation reason requires them.
- This document's addition of RFC 9846 references does **not** claim that the implementation, testcase inventory, or internal RFC review records have already been audited against every RFC 9846 delta. That delta review must be tracked separately.

## RFC reference index

The feature index above is the preferred entry point. This list provides the principal specifications and explains why older RFCs may still appear in source comments or historical test records.

- [RFC 9846 — The Transport Layer Security (TLS) Protocol Version 1.3](https://datatracker.ietf.org/doc/html/rfc9846)
  - §1.2: Relationship to RFC 8446; §1.4: Updates Affecting TLS 1.2
  - §§2.2–2.3: Resumption/PSK and 0-RTT overview
  - §4.1: Transcript Hash
  - §§4.2.1–4.2.4: Cryptographic Negotiation, ClientHello, ServerHello, HelloRetryRequest
  - §4.3: Extensions; §§4.3.1–4.3.11: supported versions, key share, PSK modes, early data, and pre_shared_key
  - §4.4: Server Parameters
  - §4.5: Authentication Messages; Certificate, CertificateVerify, Finished
  - §4.6: End of Early Data
  - §4.7: Post-Handshake Messages; NewSessionTicket, post-handshake authentication, key/IV update
  - §5: Record Protocol; §§5.1–5.5: record layer, payload protection, nonce, padding, key usage limits
  - §6: Alert Protocol
  - §7: Cryptographic Computations; §7.1: Key Schedule
  - §8: 0-RTT and Anti-Replay
- [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://datatracker.ietf.org/doc/html/rfc8446) — superseded predecessor; retain for historical implementation and review traceability.
- [RFC 5246 — The Transport Layer Security (TLS) Protocol Version 1.2](https://datatracker.ietf.org/doc/html/rfc5246) — superseded predecessor; useful for understanding legacy TLS 1.2 code paths.
- [RFC 6347 — Datagram Transport Layer Security Version 1.2](https://datatracker.ietf.org/doc/html/rfc6347)
- [RFC 9147 — The Datagram Transport Layer Security (DTLS) Protocol Version 1.3](https://datatracker.ietf.org/doc/html/rfc9147)
- [RFC 5746 — Transport Layer Security (TLS) Renegotiation Indication Extension](https://datatracker.ietf.org/doc/html/rfc5746)
- [RFC 6066 — Transport Layer Security (TLS) Extensions: Extension Definitions](https://datatracker.ietf.org/doc/html/rfc6066) — updated by RFC 9846; check the current specification for overlapping behavior.
- [RFC 7301 — Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension](https://datatracker.ietf.org/doc/html/rfc7301)
- [RFC 7685 — A Transport Layer Security (TLS) ClientHello Padding Extension](https://datatracker.ietf.org/doc/html/rfc7685)
- [RFC 7905 — ChaCha20-Poly1305 Cipher Suites for Transport Layer Security (TLS)](https://datatracker.ietf.org/doc/html/rfc7905)

## Related local study material

- [TLS testcase README](README.md) — source inventory, testcase ownership, shared fixtures, and verification boundaries.
- [Cipher-suite inventory](cipher-suites.md) — supported and studied cipher suites.
- [Packet-capture index](packet-capture.md) — recorded packet-level experiments.
- [TLS 1.3 flow sketch](tls13-flow.md) — message-order orientation.
- Internal RFC review records — normative requirement analysis, implementation findings, and verification gaps in hotplace-internal/rfc/.

## Maintenance rules

- Add a feature to the feature index when a meaningful new testcase area is introduced.
- Add or refine RFC anchors only after checking the cited RFC section; avoid guessing clause numbers.
- Keep source ownership and current verification details in [README.md](README.md), not duplicated here.
- Keep normative requirement disposition in the internal RFC roadmap and ledgers. This study map is not a replacement for those records.
