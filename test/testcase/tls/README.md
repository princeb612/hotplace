## Publication

```text
hotplace source tree
Edition 2 · Revision 1155
Source base : Revision 1155
Documented with GPT-6
— testcase inputs, procedures & verification
```

# TLS and DTLS Testcases

## 1. What

`test/testcase/tls/` is the TLS/DTLS testcase group. Its entry point, `sample.cpp`, registers tests for TLS 1.2 and TLS 1.3 processing, DTLS construction and fragmentation, selected RFC 8448 handshake traces, pre-master/traffic-secret handling, TLS 1.2 AEAD record protection, ML-KEM encoding, alerts, HelloRetryRequest, TLS 1.3 KeyUpdate, ticket/PSK binder, and early-data behavior, and YAML-driven record replay.

This directory is not one end-to-end network interoperability test. Most executable cases drive implementation APIs with constructed or captured record bytes; separate subdirectories preserve packet captures and client/server debug logs from particular experiments.

The YAML-backed path uses the `PCAP SIMPLE` schema:

- **Input:** each vector chooses `TLS` or `DTLS`, may provide SSL key-log-style secrets, and supplies an ordered list of records with a peer direction and hexadecimal bytes.
- **Processing:** the consumer creates a new `tls_session` for each vector and feeds the listed records through `dump_record`.
- **Checks:** malformed `protocol` or `dir` values cause an assertion; fatal alerts normally cause a failed testcase, with an explicit exception for `certificate_unknown`. Empty or undecodable record bytes are skipped by the current implementation.

The group also includes tests that do not use YAML, such as constructed handshake flows, explicit secret/transcript-hash comparisons, RFC 8448 traces, TLS 1.3 PSK/ticket/early-data paths, and DTLS fragmentation-oriented construction.

PCAP files and their associated Markdown client/server logs are supporting experiment inventories, not separate CTest targets. The child READMEs are intentionally maintained as inventories of these artifacts. QUIC tests are separate under `test/testcase/quic/`.

OpenSSL command-line interoperability with raw TLS 1.3 external PSKs is documented separately in [`openssl-external-psk.md`](openssl-external-psk.md). It exercises both OpenSSL `s_client` → Trial `test-tlsserver` and Trial `test-netclient` → OpenSSL `s_server`. This is a manual integration procedure, not an automatically registered CTest case; the Trial-to-Trial resumption-PSK and external-PSK socket cases remain in the `testcase_gpt_loopback_tcp` group.

The automated OpenSSL peer tests use the TLS 1.3 external-PSK session callback over a bidirectional BIO pair and remain separate from both the Trial-to-Trial production TCP loopback cases and the raw OpenSSL CLI procedure. `testcase_gpt_openssl_external_psk.cpp` covers SHA-256 and SHA-384 external-PSK selection, unknown-identity certificate fallback, both Finished messages, and bidirectional Application Data. `testcase_gpt_openssl_type33.cpp` retains the RFC 9973 custom-extension probe as a documented unsupported-peer diagnostic: the stock OpenSSL 4.0.3 client rejects the Certificate flight after selecting the external PSK, so the test reports `not_supported` rather than a Trial interoperability failure. The retained probe is not evidence of positive RFC 9973 interoperability.

The automated Trial-to-Trial loopback split is explicit: `test_tls13_full_handshake_new_session_ticket_over_loopback_tcp()` completes a full handshake, receives a NewSessionTicket, and resumes on a fresh TCP connection with ticket-backed resumption PSK. `testcase_gpt_loopback_tcp_external_psk()` dispatches the live external-PSK scenarios, including ordinary PSK-only selection, RFC 9973 type 33, unknown-identity fallback, SNI/ALPN scope, HRR continuity, and bad-binder Alert delivery. These production socket tests do not substitute for the independent OpenSSL peer tests or the OpenSSL CLI procedure. The TLS testcase CMake file explicitly globs the top-level `.cpp` files and the listed `gpt/*` subdirectories. A new source in an already-listed directory is picked up after CMake reconfiguration; a new directory must be added to the source/header globs and include-directory list.

## 2. How

### Test flow at a glance

```text
sample.cpp / testcase harness
             |
      registered test cases
             |
     +-------+-------------------+
     |                           |
direct API / fixed vectors    PCAP SIMPLE YAML
     |                           |
construct messages/keys      protocol + direction
or compare expected values   + record byte ranges
     |                           |
     +-------------+-------------+
                   |
       TLS / DTLS session processing
                   |
       +-----------+-----------+
       |                       |
 explicit assertions       status / diagnostic output
       |                       |
 expected-value evidence   limited evidence by itself

PCAP / peer logs / capture files -> experiment inventory
                                  (not separate CTest targets)
```

Use this map to distinguish a fixed expected-value assertion from a parser/status walkthrough or a stored capture. They provide different strengths of evidence.

### 2.1 Test dispatch and build inputs

1. The testcase entry point in `sample.cpp` initializes the shared testcase harness, logger, command-line options, and OpenSSL support.
2. In the normal test mode, it runs resource validation; TLS 1.3, TLS 1.2, and DTLS walkthroughs; selected RFC 8448 examples; pre-master-secret processing; TLS 1.2 AEAD and ML-KEM encoding; the `testcase_gpt()` group (including Finished, session retention, KeyUpdate, PSK, ticket, binder, HRR and early-data cases); YAML record replay; HelloRetryRequest and alert cases; and TLS/DTLS record-construction tests.

The `testcase_gpt()` dispatcher runs its groups in increasing integration complexity:

1. **Handshake negotiation and certificate policy:** `testcase_gpt_negotiation.cpp` (including `testcase_gpt_negotiation_versions.cpp`, `testcase_gpt_negotiation_selection.cpp`, `testcase_gpt_negotiation_extensions.cpp`, `testcase_gpt_negotiation_groups.cpp`, `testcase_gpt_negotiation_key_share.cpp`, `testcase_gpt_negotiation_pqc.cpp`, and `testcase_gpt_negotiation_handshake_order.cpp`), then `testcase_gpt_certificate.cpp`. The TLS 1.2 signature-policy study in `testcase_gpt_signature_algorithms_tls12.cpp` is a separate top-level measured group, not a nested certificate-dispatch case.
2. **TLS 1.2 handshake foundations:** `testcase_gpt_extended_master_secret.cpp`, then `testcase_gpt_key_exchange.cpp`.
3. **Record-state and post-handshake foundations:** `testcase_gpt_ccs.cpp`, `testcase_gpt_record_sequence.cpp`, `testcase_gpt_handshake_protection.cpp`, `testcase_gpt_record.cpp`, then `testcase_gpt_finished.cpp`, `testcase_gpt_session.cpp` for lightweight secret retention, and `testcase_gpt_post_handshake_auth.cpp` for PHA request/response context, composer, and lifecycle feature TUs.
4. **TLS 1.3 KeyUpdate traffic-key transition:** `testcase_gpt_key_update.cpp`.
5. **Ticket and PSK foundations:** `testcase_gpt_session_ticket.cpp`, `testcase_gpt_session_ticket_tls13.cpp`, `testcase_gpt_psk_ticket_age.cpp`, `testcase_gpt_psk.cpp`, `testcase_gpt_psk_binder.cpp`.
6. **HRR and PSK-offer integration:** `testcase_gpt_helloretryrequest.cpp` (with its validation TU), `testcase_gpt_psk_hrr_suite.cpp`, `testcase_gpt_psk_hrr_binder.cpp`, `testcase_gpt_psk_offer.cpp`.
7. **Early-data and renegotiation flows:** `testcase_gpt_early_data.cpp`, the four `testcase_gpt_early_data_buffer_*` feature sources, and `testcase_gpt_renegotiation.cpp`.
8. **Transport integration:** `testcase_gpt_secure_prosumer.cpp`, then `testcase_gpt_network_session_adapter.cpp`, then live `testcase_gpt_loopback_tcp.cpp` and `testcase_gpt_loopback_tcp_tls12.cpp`.

The focused Network Session TLS Adapter group separates the shared Session Send FIFO from TLS-specific Adapter behavior. Its five independent scenarios cover Adapter output FIFO/flush continuation, Windows IOCP and Linux preparation reentrancy outside the Session reservation lock, TLS cleartext input error propagation, and close-after-flush after retained ciphertext drains. These cases were moved out of the Net Send group because the TLS Adapter owns the ciphertext and handshake-specific contract.

The TLS Network Server transport group is dispatched from `testcase_gpt_loopback_tcp_network_server()` under the live loopback group. It owns TLS loopback/raw-handoff integration, TLS-Accept queue and active-handshake shutdown, failed raw-socket close retry after Worker join, TLS-Accept stop-signal retry, Worker startup rollback, Context retention after rollback close failure, and Session retirement before TLS-Accept quiescence. The active-handshake retry fixture starts the Linux Producer event loop before connecting because Linux TCP Accept is Producer-driven; Windows uses its Accept Worker. These are source-level scenario descriptions, not a claim that the current source revision has been executed.

The `negotiation` and `record` dispatchers explicitly order basic vector/record invariants before more integrated cases. Other groups keep related protocol subcases together. Parameterized malformed-vector helpers in `common`, `negotiation`, and `certificate` create fresh sessions for each variant; the CBC timing diagnostics are separate test functions. Test scenarios must initialize their own sessions and fixtures; a preceding case's negotiated state or result must not be a precondition for a later case. Tests that temporarily change process-wide TLS group policy, cipher-suite allow-lists, or shared certificate stores must use scope-bound snapshot/restore guards, including on early returns; each test must establish the policy it requires.

The group-policy and cipher-suite guards preserve the effective policy across the complete registered tables, not only locally supported entries. The default unrestricted policy must not be reconstructed as a restricted allow-list containing only supported groups or suites; dedicated regression cases cover both restoration boundaries. Shared certificate-key mutations use key-ID-scoped or whole-store scope guards. The TLS 1.3 ticket/early-data resumption case temporarily sets the advisor-wide ALPN preference to `h2` while parsing ClientHello and clears it immediately afterward; no other GPT testcase currently changes that ALPN setting.

TLS 1.3 handshake protection changes at the ServerHello boundary. HelloRetryRequest is a special branch: ClientHello2 remains plaintext, but the final ServerHello closes that retry window and subsequent handshake messages require protection.

```mermaid
flowchart TD
    CH1["ClientHello1: plaintext"] --> SH{"ServerHello response"}
    SH -->|HelloRetryRequest| CH2["ClientHello2: plaintext retry window"]
    CH2 --> FINAL["Final ServerHello"]
    SH -->|Final ServerHello| FINAL
    FINAL --> KEYS["Activate directional handshake traffic keys"]
    KEYS --> ENCRYPTED["EncryptedExtensions and remaining handshake: protected"]
    KEYS --> REJECT["Reject later plaintext ClientHello / ServerHello"]
    REJECT --> KEEP["Keep active protection; reset only invalid handshake cursors"]
```

The KeyUpdate suite is a separate TLS 1.3 post-handshake study path. Its 13 independently dispatched scenarios move from payload and sender prerequisites through record framing, directional traffic-secret changes, failure atomicity, request/response coordination, and finally PHA transcript continuity:

```mermaid
flowchart TD
    CODEC["KeyUpdate payload and Finished prerequisite"] --> RECORD["Plaintext final-record rule and protected receive framing"]
    RECORD --> DERIVE["Derive next traffic secret for one direction"]
    DERIVE --> ACTIVATE["Activate the new key/IV and reset that direction's sequence"]
    ACTIVATE --> LIMIT["Enforce per-generation usage limits"]
    LIMIT --> FAIL["Malformed record / activation failure: retain prior state"]
    FAIL --> COORD["request_update coordination and peer response ordering"]
    COORD --> PHA["Preserve the independent PHA transcript"]
```

KeyUpdate is directional: updating one traffic direction must not rotate the opposite direction. A successful receive transition derives and activates the next read traffic material only after the KeyUpdate record is authenticated and accepted; malformed input or activation failure must not partially commit the new generation. The request bit asks the peer to send its own KeyUpdate, so the response is a separate directional transition rather than an implicit simultaneous key change.

### TLS 1.2 renegotiation and signature-policy study paths

TLS 1.2 renegotiation is not enabled merely because a peer sends a new ClientHello. The tests separate local opt-in, RFC 5746 support negotiated by the original handshake, and the verify_data binding carried by the renegotiation ClientHello. Once accepted, the old directional record keys remain active until each peer's ChangeCipherSpec independently activates its pending keys.

```mermaid
flowchart TD
    EST["Completed TLS 1.2 connection"] --> POLICY{"Local renegotiation enabled?"}
    POLICY -->|No| DECLINE["Decline locally / warning no_renegotiation"]
    POLICY -->|Yes| SECURE{"RFC 5746 secure renegotiation negotiated?"}
    SECURE -->|No| DECLINE
    SECURE -->|Yes| SIGNAL["HelloRequest or client-initiated ClientHello"]
    SIGNAL --> BIND["Validate renegotiation_info against prior Finished verify_data"]
    BIND --> HANDSHAKE["Run new TLS 1.2 handshake under existing record keys"]
    HANDSHAKE --> C_CCS["Client CCS activates client-direction pending keys"]
    C_CCS --> S_CCS["Server CCS activates server-direction pending keys"]
    S_CCS --> FIN["Both Finished messages complete"]
    FIN --> READY["Return to established one_rtt flow"]
    DECLINE --> EST
```

The TLS 1.3 compatibility case is intentionally separate: setting the legacy TLS 1.2 option must not add `renegotiation_info` or create a post-handshake renegotiation path.

Signature offers are also direction- and message-context-specific. The TLS 1.2 ServerKeyExchange checks the ClientHello offer (or the applicable default when the extension is absent). TLS 1.3 keeps the ClientHello offer for server CertificateVerify separate from the signature_algorithms list in CertificateRequest, which constrains the client's CertificateVerify response:

```mermaid
flowchart TD
    CH["ClientHello signature_algorithms"] --> SERVER["Server authentication signature policy"]
    SERVER --> SKE["TLS 1.2 ServerKeyExchange"]
    SERVER --> CV["TLS 1.3 server CertificateVerify"]
    CR["TLS 1.3 CertificateRequest signature_algorithms"] --> CLIENT["Client CertificateVerify selection"]
    CH -. "does not replace" .-> CR
```

The negotiation suite is also ordered as a study path, from wire invariants to stateful selection:

```mermaid
flowchart TD
    CH["ClientHello: supported_groups and initial key_share"] --> V{"Negotiated TLS version?"}

    V -->|TLS 1.2| T12["Filter TLS 1.3-only and PQC groups"]
    T12 --> T12G{"Mutual TLS 1.2 group?"}
    T12G -->|Yes| T12K["Continue TLS 1.2 key exchange"]
    T12G -->|No| FAIL["handshake_failure"]

    V -->|TLS 1.3| PQC{"Mutual PQC group after local-capability filtering?"}
    PQC -->|Yes| P["Select highest-priority mutual PQC group"]
    PQC -->|No| CLASSICAL{"Mutual classical group?"}
    CLASSICAL -->|Yes| C["Select classical fallback"]
    CLASSICAL -->|No| FAIL

    P --> SHARE{"Does ClientHello1 contain the selected key_share?"}
    C --> SHARE
    SHARE -->|Yes| SH["Continue with ServerHello"]
    SHARE -->|No| HRR["HelloRetryRequest: selected_group"]
    HRR --> CH2["ClientHello2: key_share for selected_group"]
    CH2 --> SH
```

For TLS 1.3 group selection, `supported_groups` describes the peer's supported set while `key_share` carries only the public shares actually sent in ClientHello1. Version eligibility and local cryptographic capability are applied before group selection. The server prefers the highest-priority mutually supported PQC group; if no PQC group is mutually available, it can fall back to a mutually supported classical group. If the selected group has no initial share, HRR requests that group and ClientHello2 supplies its share. `testcase_gpt_negotiation_key_share.cpp` separately demonstrates local key-generation failure propagation, EC/XDH peer-key validation, and the distinction between active-handshake processing and explicit passive-capture parsing. This diagram summarizes the testcase progression, not a replacement for the protocol's normative rules.

#### Handshake-message ordering before ServerHello

The first server handshake message expected after ClientHello is ServerHello. The tests keep the protocol-specific server flights separate and check that a different server message cannot skip the boundary. TLS 1.2 HelloRequest is a distinct renegotiation exception; DTLS 1.2 has its own pre-ServerHello HelloVerifyRequest cookie exchange.

```mermaid
flowchart TD
    CH["ClientHello"] --> EXPECT{"Next server message"}
    EXPECT -->|ServerHello| SH["ServerHello accepted"]
    EXPECT -->|DTLS 1.2 HelloVerifyRequest| HVR["Validate cookie challenge"]
    HVR --> CH2["ClientHello with cookie"]
    CH2 --> EXPECT
    EXPECT -->|Other server handshake message| ALERT["Fatal unexpected_message"]
    SH --> VERSION{"Negotiated protocol"}
    VERSION -->|TLS 1.2| T12["optional Certificate → optional ServerKeyExchange → optional CertificateRequest → ServerHelloDone"]
    VERSION -->|TLS 1.3| T13["EncryptedExtensions → optional CertificateRequest → Certificate / CertificateVerify → Finished"]
```

#### Post-Handshake Authentication lifecycle

Post-Handshake Authentication is separate from the main handshake's optional CertificateRequest. The server's request carries a context that the client must echo in its Certificate response. A non-empty Certificate is followed by CertificateVerify and Finished; an empty Certificate is an explicit decline, so CertificateVerify is not sent. The request context remains pending until the response Finished completes the exchange.

```mermaid
flowchart TD
    READY["TLS 1.3 application traffic active"] --> OFFER{"ClientHello offered post_handshake_auth?"}
    OFFER -->|No| REFUSE["Reject PHA CertificateRequest"]
    OFFER -->|Yes| REQUEST["Server sends CertificateRequest with unique context"]
    REQUEST --> CERT["Client Certificate echoes request_context"]
    CERT --> EMPTY{"Certificate list empty?"}
    EMPTY -->|Yes| DECLINE["Decline authentication"]
    EMPTY -->|No| VERIFY["Client CertificateVerify"]
    DECLINE --> FIN["Client Finished"]
    VERIFY --> FIN
    FIN --> COMPLETE["Complete matching pending request context"]
    COMPLETE --> READY
```

The tests also keep each outstanding request's signature_algorithms policy associated with its own context. Session reset and fatal-alert cleanup retire pending PHA state; an empty Certificate does not authorize a following CertificateVerify.

#### HelloRetryRequest with PSK selection and decline

The HRR path preserves the original ClientHello identity snapshot and transcript transition. ClientHello2 must supply the requested key share and recompute its binder. The final ServerHello decides whether the connection continues with the selected PSK schedule or discards the provisional PSK and continues with the full-handshake schedule.

```mermaid
flowchart TD
    CH1["ClientHello1: key_share + optional PSK"] --> HRR["HelloRetryRequest: requested group"]
    HRR --> SNAP["Retain ClientHello1 PSK identity snapshot and HRR transcript"]
    SNAP --> CH2["ClientHello2: requested key_share + recomputed binder"]
    CH2 --> FINAL["Final ServerHello"]
    FINAL --> SELECT{"PSK selected?"}
    SELECT -->|Yes| PSK["Continue PSK key schedule"]
    PSK --> GATE["Main-handshake CertificateRequest prohibited"]
    SELECT -->|No| DROP["Discard provisional resumption_early"]
    DROP --> FULL["Derive zero-PSK full-handshake secrets"]
    FULL --> CERTREQ["CertificateRequest may be used when configured"]
```

The separate RFC 9973 flight tests distinguish ordinary external PSK (PSK-only server flight) from the negotiated type-33 profile (server Certificate and CertificateVerify, with optional client authentication). A local type-33 opt-in alone is not treated as a negotiated profile.

#### TLS 1.3 NewSessionTicket and resumption path

A TLS 1.3 ticket is issued only after the authenticated handshake state permits it. The client validates the ticket fields, derives a PSK from the resumption master secret and ticket nonce, and stores the ticket with its own metadata. A later connection offers ticket identities and binders; early-data permission is a per-ticket allowance, not a record-size limit.

```mermaid
flowchart TD
    FIN["Server Finished and Client Finished authenticated"] --> NST["Server issues NewSessionTicket"]
    NST --> VALID["Validate lifetime, identity, extensions, and resumption secret"]
    VALID --> PSK["Derive ticket PSK from resumption master secret and nonce"]
    PSK --> CACHE["Cache identity, PSK, age_add, lifetime, SNI/ALPN, and early-data allowance"]
    CACHE --> NEW["New connection: ClientHello offers ticket identity and binder"]
    NEW --> SELECT{"Server finds an eligible identity and verifies binder?"}
    SELECT -->|No| FALLBACK["Decline PSK and continue certificate-authenticated handshake"]
    SELECT -->|Yes| RESUME["Select ticket PSK for resumption"]
    RESUME --> ZERO{"Client offered early_data and ticket allows it?"}
    ZERO -->|Yes| EARLY["Apply that ticket's max_early_data_size"]
    ZERO -->|No| FULL["Continue without 0-RTT"]
    EARLY --> COMPLETE["Complete resumed handshake"]
    FULL --> COMPLETE
    FALLBACK --> COMPLETE
```

The cache tests retain multiple tickets independently, including each nonce-derived PSK and its SNI/ALPN/lifetime/age metadata. The early-data allowance is stored with the matching identity; it is distinct from the TLS 1.3 `record_size_limit`, which applies to the complete TLSInnerPlaintext.

#### TLS 1.2 signature_algorithms policy path

The focused TLS 1.2 tests follow the offer from ClientHello parsing through ServerKeyExchange verification and the next-ClientHello reset. A well-formed vector is a sequence of complete two-byte `SignatureAndHashAlgorithm` pairs; the tests reject empty, odd, truncated, and trailing-byte encodings. When the extension is absent, the TLS 1.2 default policy applies rather than a stale offer from an earlier ClientHello.

```mermaid
flowchart TD
    CH["ClientHello"] --> EXT{"signature_algorithms present?"}
    EXT -->|Yes| VEC["Parse vector of complete 2-byte pairs"]
    EXT -->|No| DEF["Use TLS 1.2 default policy"]
    VEC --> VALID{"Vector well formed?"}
    VALID -->|No| DE["decode_error"]
    VALID -->|Yes| OFFER["Current offered signature pairs"]
    OFFER --> SKE["ServerKeyExchange signature"]
    DEF --> SKE
    SKE --> MATCH{"Allowed by offer/default, suite, key and local policy?"}
    MATCH -->|No: invalid pair| IP["illegal_parameter"]
    MATCH -->|No: deprecated scheme| IS["insufficient_security"]
    MATCH -->|Yes| ACCEPT["Accept and advance handshake state"]
    ACCEPT --> NEXT["Next ClientHello"]
    NEXT --> RESET["Replace current offer; omission clears stale pairs"]
```

Each ServerKeyExchange reader variant creates a fresh session, so its offer, alerts, and handshake status are independent. The test key is shared only as immutable signing input. The writer cases separately verify scheme selection and certificate/private-key alignment, including RSA-PSS/PSS coexistence and the missing-certificate failure path.

The diagram is a learning outline, not a promise that every optional message appears in every handshake. TLS 1.2 Certificate is present for certificate-authenticated suites and may be absent for PSK/anonymous suites; ServerKeyExchange depends on the selected key-exchange suite, and CertificateRequest appears only when client authentication is requested. TLS 1.3 certificate authentication is absent from PSK-only handshakes. The focused ordering tests also distinguish a peer protocol violation from local API misuse: peer input in the wrong direction produces fatal `unexpected_message`, while an invalid local write returns `invalid_parameter` without sending an alert or resetting the session. Typed handlers enforce their own protocol and handshake prerequisites; the unknown-message fallback prevents an unhandled message from bypassing the same boundary.

#### Finished verification and record-protection transition

Finished is both an authentication checkpoint and a record-layer state boundary. The tests separate the protocol-version-specific effects so a reader can see which state changes only after successful verification:

```mermaid
flowchart TD
    F["Receive Finished"] --> P["Check direction and handshake prerequisites"]
    P --> H["Calculate expected verify_data from transcript and Finished key"]
    H --> V{"verify_data valid?"}
    V -->|No| R["Reject; do not commit Finished state"]
    V -->|Yes, TLS 1.3| A13["Activate application traffic secret for this direction"]
    A13 --> Z13["Reset this direction's record sequence to zero"]
    V -->|Yes, TLS 1.2| A12["Commit Finished; preserve record sequence progression"]
    A12 --> T12["Keep a newly issued ticket pending until Server Finished is authenticated"]
    Z13 --> NEXT["Continue with application traffic"]
    T12 --> NEXT
```

For TLS 1.3, the client and server directions cross the handshake-to-application epoch independently; processing one Finished must not switch the opposite direction early. TLS 1.2 does not perform that TLS 1.3 traffic-secret epoch transition at Finished. Its session-ticket tests separately verify that a received ticket is staged and only published after Server Finished authentication. Post-Handshake Authentication Finished uses the client application traffic secret and its own PHA response context.

#### Record-size limits and TLSInnerPlaintext accounting

The tests distinguish the protocol's record-size ceiling, the peer-negotiated record_size_limit, and the TLS 1.3 early-data allowance. They count different byte ranges:

```mermaid
flowchart TD
    APP["Application Data bytes"] --> INNER["TLSInnerPlaintext: content + inner content type + padding"]
    INNER --> LIMIT["Check negotiated record_size_limit"]
    LIMIT -->|Within limit| ENC["Encrypt and serialize record"]
    LIMIT -->|Too large| REJECT["Reject before encryption / sequence consumption"]
    APP --> EARLY["Early-data byte accounting"]
    EARLY --> COUNT["Count content bytes only"]
```

For TLS 1.3, record_size_limit applies to the complete TLSInnerPlaintext, including its inner content-type byte and padding. The NewSessionTicket max_early_data_size accounting is different: it counts application-data content and excludes the inner content type and padding. Keeping these quantities separate prevents a padded record from consuming more early-data allowance than its application payload.

### Live transport study path

The transport tests progress from the secure-prosumer boundary to complete loopback handshakes. The TLS 1.3 path first establishes a successful connection and ticket/PSK/PHA behavior, then exercises authentication failures and protected-alert delivery. The TLS 1.2 path covers renegotiation and concurrent application sends before testing peer, callback, and transport-driven session retirement.

```mermaid
flowchart TD
    APP["Secure prosumer: queue, disconnect, fatal alert"] --> TLS13["TLS 1.3 loopback"]
    TLS13 --> TICKET["Full handshake and fresh-connection ticket resumption"]
    TICKET --> PSK["External PSK: scope, fallback, RFC 9973, HRR"]
    PSK --> PHA["Post-Handshake Authentication request/response"]
    PHA --> FAIL13["Finished / PHA verification failures and protected alerts"]
    FAIL13 --> TLS12["TLS 1.2 loopback"]
    TLS12 --> RENEG["Renegotiation and concurrent application sends"]
    RENEG --> RETIRE["Peer alert / timeout / malformed input / send failure"]
    RETIRE --> EVENT["Network event-loop retirement"]
```

### Scenario documentation, isolation, and file size

- Each independently registered testcase function starts with a concise `Scenario`, `Action`, and `Expected` description. Fixture/build helpers and dispatcher functions are not standalone scenarios.
- Each scenario creates its own session and mutable fixture state. A testcase must not depend on negotiated state, alerts, counters, keys, tickets, or return values left by an earlier testcase.
- For sequential wire construction, prefer `binary_stream::append*()` so fields remain in one fluent encoding chain. Use `binary_append*()` only when an existing API requires appending directly to a caller-owned `binary_t` and a stream adapter would add no value; add a narrow `binary_stream` interface when that preserves the fluent chain cleanly. When a test rewrites an already serialized wire fixture, rebuild the affected prefix, replacement field, and suffix with `binary_stream` whenever practical, then recalculate enclosing extension, Handshake, and record lengths explicitly. Reserve direct `binary_t` insertion/erasure for tests whose purpose is specifically in-place mutation of serialized bytes or for non-wire result collections. The ClientHello `supported_versions` and negotiation-vector rewrite/removal fixtures use `binary_stream` to keep nested length updates in one ordered builder; the malformed PSK binder fixture appends its binder block through the same fluent builder.

The `supported_versions` mutation helpers are fixture builders, not protocol implementation paths. They make the nested wire-length dependency explicit for study and keep the test's changed ClientHello internally consistent:

```mermaid
flowchart TD
    A[Parse TLS record and ClientHello] --> B[Locate supported_versions]
    B --> C{Fixture operation}
    C -->|Replace| D[Build replacement extension body]
    C -->|Remove| E[Omit the extension]
    D --> F[Recompute extension-block length]
    E --> F
    F --> G[Recompute Handshake length]
    G --> H[Recompute TLS record length]
    H --> I[Rebuild wire in binary_stream]
    I --> J[Parse and negotiate the resulting ClientHello]
```

- If a test modifies process-wide singleton state (for example, the advisor's certificate-key store), preserve existing entries and restore the prior state with a scope-bound guard. Prefer RAII so restoration also occurs on early exits.
- Any worker thread started by a testcase must be joined before that testcase returns. Keep asynchronous state local to the scenario.
- Keep each source file at or below 100 KB. If it grows beyond that threshold, split it by feature module, TLS version, or a coherent subfeature; update the dispatcher and this ownership table together. Do not change build configuration merely to support source reorganization.
- Dispatcher comments should explain the progression from basic framing/policy checks to stateful handshake flows and live transport integration. Preserve the established group order unless this document is deliberately revised with the code.


### GPT testcase source ownership

| Source | Testcase responsibility |
|---|---|
| `testcase_gpt.cpp` | Declare and dispatch the GPT testcase groups in the documented order |
| `testcase_gpt_common.cpp/.hpp` | Shared wire parsing, `binary_stream` ClientHello fixture-rebuild, serialized-byte insertion and fixed-width replacement helpers, session fixtures, TLS group-policy and cipher-suite allow-list snapshot/restore guards, and per-key-ID certificate-store snapshot/restore guard; no standalone testcase group |
| `testcase_gpt_negotiation.cpp` | Dispatcher-only progression through ClientHello vectors, pre-selection version checks, TLS 1.2 selection, key-share/PQC selection, post-selection downgrade checks, handshake ordering, and session status; no synthetic testcase boundary |
| `testcase_gpt_negotiation_vectors.cpp` | ClientHello/ServerHello cipher-suite vector framing and optional extensions-field boundaries |
| `testcase_gpt_negotiation_versions.cpp` | `supported_versions` vector validation, unknown-version handling, deprecated-version rejection, no-common-version handling, TLS 1.2 fallback, and downgrade-sentinel validation; exposes pre-/post-selection phases |
| `testcase_gpt_negotiation_handshake_order.cpp` | TLS 1.2, TLS 1.3, and DTLS 1.2 pre-ServerHello typed-message ordering, DTLS HelloVerifyRequest boundary, peer-versus-local direction errors, and unknown-message fallback |
| `testcase_gpt_negotiation_selection.cpp` | TLS 1.2 cipher-suite/compression selection, TLS 1.3 PSK-hash versus cipher-suite preference, and ordered dispatch into supported-group tests |
| `testcase_gpt_negotiation_extensions.cpp` | TLS 1.2 ClientHello extension-offer capture, SCSV-authorized renegotiation_info handling, ServerHello response-offer validation, and extension-offer lifecycle/reset behavior; focused dispatcher |
| `testcase_gpt_negotiation_groups.cpp` | TLS 1.2/1.3 supported-group version eligibility, local group-policy parsing, TLS 1.2 PQC exclusion, TLS 1.3 fallback and PQC preference, server ordering, and HRR/ClientHello2 continuity |
| `testcase_gpt_negotiation_groups_pqc.cpp` | Focused PQC group scenarios: TLS 1.2 exclusion, TLS 1.3 client fallback/preference, server peer-order preservation, and selected PQC key-share generation |
| `testcase_gpt_negotiation_key_share.cpp` | Client key-share writer error propagation, EC/XDH peer-key validation, and active/passive TLS 1.3 PQC ServerHello share parsing |
| `testcase_gpt_negotiation_pqc.cpp` | TLS 1.3 ClientHello PQC-first vector preference, classical-only local policy, classical fallback, no-common-group failure, and PSK-KE fallback |
| `testcase_gpt_negotiation_status.cpp` | Composer send/wait error propagation and session-status wait, reset, and hook behavior |
| `testcase_gpt_certificate.cpp` | Dispatch TLS 1.3 CertificateVerify and main-handshake CertificateRequest tests; PHA-only cases and TLS 1.2 signature-algorithm compatibility are excluded |
| `testcase_gpt_certificate_verify.cpp` | TLS 1.3 CertificateVerify signature-scheme policy and signature validation |
| `testcase_gpt_signature_algorithms_tls12.cpp` | TLS 1.2 ClientHello signature_algorithms vector, ServerKeyExchange signature-policy enforcement, and offer-reset lifecycle; includes its focused dispatcher |
| `testcase_gpt_certificate_request.cpp` | CertificateRequest signature_algorithms, main-handshake PSK compatibility, direction, ordering, and handshake-state gates; PHA offer/PSK gate cases are invoked by the PHA dispatcher |
| `testcase_gpt_post_handshake_auth.cpp` | Sole PHA dispatcher for Certificate response context, empty decline, signature-policy correlation, session-reset cleanup, pending-request lifecycle, request ordering/offer/HRR gates, and PSK-resumed PHA eligibility |
| `testcase_gpt_post_handshake_auth_request.cpp` | PHA request composer plus CertificateRequest ordering, context, offer-lifecycle, malformed-offer, direction, HRR-consistency, and RFC 9846 external-PSK prohibition cases |
| `testcase_gpt_post_handshake_auth_composer.cpp` | PHA client Certificate authentication composer, client-identity setup, and ticket-resumed PHA composer flow |
| `testcase_gpt_extended_master_secret.cpp` | TLS 1.2 Extended Master Secret extension wire shape, handshake context, direction, and serialization validation |
| `testcase_gpt_key_exchange.cpp` | TLS 1.2 ClientKeyExchange postprocess failure, missing key-exchange material, and handshake-state preservation |
| `testcase_gpt_ccs.cpp` | TLS 1.2 ChangeCipherSpec transitions and TLS 1.3 compatibility CCS windows |
| `testcase_gpt_record_sequence.cpp` | TLS 1.2 directional record-sequence exhaustion and reserve behavior |
| `testcase_gpt_handshake_protection.cpp` | Six independently reported TLS 1.3 scenarios for duplicate ServerHello guards, ServerHello scheduling, fatal-reset recovery, post-ServerHello plaintext rejection, HRR plaintext-window handling, and second-HRR rejection |
| `testcase_gpt_record.cpp` | Dispatcher preserving the original TLS/DTLS record scenario order across feature sources |
| `testcase_gpt_record_protection.cpp` | TLS 1.2 directional CCS/cipher state, truncated AEAD input, TLS 1.3 inner-plaintext parsing, AEAD key-usage limits, and early-data byte accounting; exposes two ordered dispatcher phases |
| `testcase_gpt_record_cbc_mte.cpp` | TLS 1.2 CBC MtE padding validation, one-byte padding boundary, and optional timing diagnostics |
| `testcase_gpt_record_limits.cpp` | TLS record plaintext/ciphertext framing limits and negotiated `record_size_limit` enforcement |
| `testcase_gpt_record_dtls.cpp` | DTLS 1.3 plaintext content-type demultiplexing, minimum ciphertext sample/padding, and DTLS publisher segment/PMTU boundaries |
| `testcase_gpt_record_fragmentation.cpp` | TLS 1.3 protected Handshake fragmentation, PHA reassembly, and interleaved-message rejection |
| `testcase_gpt_record_transport.cpp` | TLS record writer, DTLS publisher, and trial socket send-failure propagation |
| `testcase_gpt_finished.cpp` | Ordered dispatcher for Finished prerequisites, record transitions, PHA Finished, and TLS 1.2/TLS 1.3 verification-failure scenarios |
| `testcase_gpt_finished_state.cpp` | Finished prerequisites, record sequence transitions, and TLS 1.3 handshake-to-application epoch integration |
| `testcase_gpt_session.cpp` | Ordered dispatcher for default secret retention, TLS 1.2/1.3 lightweight compaction, and Trial server-builder policy |
| `testcase_gpt_session_lightweight.cpp` | TLS 1.2/1.3 lightweight-session secret-retention and builder-created versus directly constructed Trial server-session behavior |
| `testcase_gpt_finished_pha.cpp` | TLS 1.3 PHA Finished completion, failure-state retention, CertificateVerify ordering, interleaving rejection, and PSK Finished without certificate authentication |
| `testcase_gpt_finished_validation.cpp` | TLS 1.2/TLS 1.3 invalid Finished verify_data handling, protected alert direction, and TLS 1.2 record-sequence integration |
| `testcase_gpt_key_update.cpp` | Ordered dispatcher preserving the original TLS 1.3 KeyUpdate scenario order |
| `testcase_gpt_key_update_codec.cpp` | KeyUpdate payload encoding/decoding and sender Finished/version prerequisites |
| `testcase_gpt_key_update_record.cpp` | Plaintext KeyUpdate record-final boundary and protected-record receive framing |
| `testcase_gpt_key_update_traffic.cpp` | Directional traffic-material derivation/activation and generation limits |
| `testcase_gpt_key_update_flow.cpp` | Protected-record failure atomicity, sender request/response coordination, and PHA transcript continuity |
| `testcase_gpt_session_ticket.cpp` | TLS 1.2 SessionTicket dispatcher preserving negotiation and abbreviated-resumption scenario order |
| `testcase_gpt_session_ticket_negotiation.cpp` | Ordered dispatcher preserving the original 13 TLS 1.2 SessionTicket negotiation scenario calls |
| `testcase_gpt_session_ticket_store.cpp` | TLS 1.2 NewSessionTicket wire format, issuance prerequisites, and server-side ticket staging/confirmation lifecycle |
| `testcase_gpt_session_ticket_wire.cpp` | TLS 1.2 EMS and SessionTicket extension wire validation, ClientKeyExchange postprocess failure, and handshake-level offer/acknowledgement tracing |
| `testcase_gpt_session_ticket_policy.cpp` | TLS 1.2 ticket eligibility, mixed-version suppression, cached SNI/ALPN/cipher/EtM binding, EMS transition/mismatch policy, and Session ID length boundaries |
| `testcase_gpt_session_ticket_resumption.cpp` | TLS 1.2 abbreviated handshake, renewed resumption, unknown/expired ticket fallback, and renewal publication/discard behavior around authenticated Finished messages |
| `testcase_gpt_session_ticket_invalid_finished.cpp` | TLS 1.2 abbreviated SessionTicket renewal discard after invalid Server Finished or Client Finished authentication |
| `testcase_gpt_session_ticket_tls13.cpp` | NewSessionTicket field/lifetime validation, independent ticket-cache behavior, Finished/resumption-master lifecycle, then per-ticket early-data allowance and fresh-connection 0-RTT resumption |
| `testcase_gpt_session_ticket_tls13_validation.cpp` | NewSessionTicket lifetime bounds, malformed/truncated wire fields, empty identity, missing resumption secret, early-data metadata, and advertised PSK-mode validation |
| `testcase_gpt_session_ticket_tls13_lifecycle.cpp` | Server/Client Finished issuance gates, QUIC handshake-completion requirement, early resumption-master derivation, and Finished-order validation |
| `testcase_gpt_session_ticket_tls13_early_data.cpp` | Per-ticket early-data allowance issuance/caching, fresh-connection 0-RTT resumption/accounting, and server-side modulo-2^32 ticket-age decoding |
| `testcase_gpt_session_ticket_tls13_cache.cpp` | Independent client ticket-cache entries, per-ticket metadata, and server-issued ticket nonce uniqueness |
| `testcase_gpt_psk_ticket_age.cpp` | TLS 1.3 PSK ticket-age and lifetime eligibility |
| `testcase_gpt_psk.cpp` | Dispatcher-only progression through PSK extension framing, initial selection, store/ticket setup, external PSK and RFC 9973, composed handshake, and unusable-offer fallback; no synthetic testcase boundary |
| `testcase_gpt_psk_extension.cpp` | PSK extension vector framing, key-exchange-modes encoding/context validation, malformed-length handling, EncryptedExtensions PSK-state rollback, and RFC 9973 type-33 body/context, companion-extension, early_data-exclusion, and resumption-identity rejection checks |
| `testcase_gpt_psk_external.cpp` | TLS 1.3 external-PSK ClientHello identity/binder construction, server identity resolution, hash-compatible suite selection, and mixed ticket/external identity mapping |
| `testcase_gpt_psk_store.cpp` | TLS 1.3 resumption-ticket store identity lifecycle and external-PSK store provisioning/identity lifecycle |
| `testcase_gpt_psk_type33.cpp` | RFC 9973 type-33 external-only PSK offer filtering, `psk_dhe_ke` prerequisite, HRR marker continuity, and ServerHello acknowledgement/negotiated-state validation |
| `testcase_gpt_psk_selection.cpp` | TLS 1.3 resumption-ticket store CRUD/sharing, initial PSK selection consistency, external-PSK store/provisioning API lifecycle, ClientHello external-PSK identity and per-hash binder construction, server wire-ordered ticket/external identity lookup and ext-binder verification/SNI-ALPN scope rejection, unified mixed-list selected_identity/hash/Early Secret mapping, RFC 9973 type-33 external-only identity filtering, `psk_dhe_ke` enforcement before binder verification and during ServerHello selection, HRR offer-marker continuity, explicit ServerHello acknowledgement and negotiated-state validation, profile-specific bad-binder `illegal_parameter` versus ordinary external-PSK `decrypt_error`; ServerHello/client validation, unoffered identity/mode/cipher rejection, and unusable-offer fallback |
| `testcase_gpt_psk_handshake.cpp` | PSK-KE key-schedule derivation, PSK server-flight composition, then HRR CertificateRequest gate (increasing integration complexity) |
| `testcase_gpt_psk_handshake_hrr.cpp` | HRR CertificateRequest gate when the provisional PSK candidate is selected or declined |
| `testcase_gpt_psk_handshake_flight.cpp` | TLS 1.3 ticket and ordinary external-PSK server flights omitting Certificate/CertificateVerify, RFC 9973 type-33 ClientHello composer opt-in and external-only PSK filtering, production-composer ClientHello2 reconstruction from the retained PSK snapshot after HRR and mutable-store removal, automatic client-composer rejection of a half-configured client identity before response-flight construction, automatic post-ServerHello client-flight composer phase for Certificate plus CertificateVerify or empty-Certificate responses when requested, Finished-only behavior without CertificateRequest, and server-side parsing, type-33 server Certificate/CertificateVerify flight, configured main-handshake CertificateRequest emission and ordinary-external-PSK refusal, client Certificate/CertificateVerify or empty-Certificate response parsing, main-handshake client Finished ordering, client Finished composer wait, and PSK Finished completion |
| `testcase_gpt_psk_handshake_key_schedule.cpp` | TLS 1.3 PSK-KE key-schedule derivation and round-trip validation |
| `testcase_gpt_psk_ticket.cpp` | Six independently registered TLS 1.3 scenarios: ticket issuance/PSK agreement, first-identity fresh resumption, second-identity 0-RTT rejection, store-backed early-data decline, zero-lifetime ticket discard, and nonce-to-PSK known-answer derivation including SHA-384 |
| `testcase_gpt_psk_binder.cpp` | Independent TLS 1.3 PSK binder scenarios ordered from RFC 8448 SHA-256/SHA-384 known-answer vectors through offer prerequisites, ClientHello serialization, malformed-offer rejection, server identity/binder selection, and unknown-identity fallback/tampering |
| `testcase_gpt_helloretryrequest.cpp` | Ordered HRR path: selected-group/ClientHello2 validation, normal key_share retry, second-HRR rejection, then PSK-decline/full-handshake schedule |
| `testcase_gpt_helloretryrequest_helpers.hpp` | Shared ClientHello/ServerHello wire-construction and record-send helper interface for HRR flow and validation TUs |
| `testcase_gpt_helloretryrequest_validation.cpp` | ServerHello/HRR selected-group validation and ClientHello2 key_share presence, cardinality, and entry validation; uses the explicit shared helper interface |
| `testcase_gpt_psk_hrr_suite.cpp` | PSK hash compatibility and mixed-ticket cache filtering before selected-suite preservation through the final ServerHello |
| `testcase_gpt_psk_hrr_suite_hash.cpp` | HRR PSK hash compatibility and ClientHello2 suppression of incompatible ticket hashes |
| `testcase_gpt_psk_hrr_suite_cache.cpp` | Mixed ticket-cache filtering, ClientHello2 identity omission/order, and psk_key_exchange_modes continuity |
| `testcase_gpt_psk_hrr_suite_selection.cpp` | HRR selected cipher-suite preservation and final ServerHello suite consistency |
| `testcase_gpt_psk_hrr_binder.cpp` | Dispatcher preserving the original seven HRR/PSK-binder scenarios in their original order |
| `testcase_gpt_psk_hrr_binder_transcript.cpp` | Synthetic message_hash + HRR + truncated ClientHello2 transcript construction and independent binder known-answer/mutation validation |
| `testcase_gpt_psk_hrr_binder_selection.cpp` | Mixed-hash selected_identity mapping, mixed ticket/external PSK snapshot continuity across HRR, ClientHello2 PSK identity filtering/removal, and post-HRR store-mutation isolation |
| `testcase_gpt_psk_hrr_binder_flow.cpp` | HRR transcript-hash transition, independent zero-PSK fallback handshake, then full ClientHello1-HRR-ClientHello2 binder round trip |
| `testcase_gpt_psk_hrr_binder_flow_transcript.cpp` | HRR transcript-hash transition, second-HRR rejection, and post-HRR zero-PSK fallback handshake |
| `testcase_gpt_psk_hrr_binder_flow_helpers.hpp` | Shared declaration for the ClientHello2 binder-validation helper used by flow selection and validation TUs |
| `testcase_gpt_psk_hrr_binder_flow_validation.cpp` | ClientHello2 selected-identity/PSK-mode/identity validation and binder verification helper implementation |
| `testcase_gpt_psk_hrr_binder_flow_fallbacks.cpp` | Shared post-HRR fallback helpers for an unoffered cached PSK and a binder-verified candidate declined by the final ServerHello; invoked within flow-selection scenarios, with no standalone testcase boundary |
| `testcase_gpt_psk_hrr_binder_flow_selection.cpp` | Post-HRR PSK selection, Finished-flight completion, and PSK decline/fallback integration |
| `testcase_gpt_psk_hrr_binder_flow_rejections.cpp` | Post-HRR retry-continuity rejection (second HRR, changed PSK identity/modes), out-of-range selected_identity, early-data discard/acceptance rejection, and provisional-state cleanup |
| `testcase_gpt_psk_offer.cpp` | Dispatcher preserving the original 14-scenario order across the PSK-offer feature groups |
| `testcase_gpt_psk_offer_session.cpp` | Fresh resumption-session state, HRR hash filtering, early-data serialization eligibility, and terminal early key-schedule failures |
| `testcase_gpt_psk_offer_selected_identity.cpp` | ServerHello PSK selected_identity encoding, offered-index range, and selected-ticket cipher-suite hash compatibility; focused dispatcher |
| `testcase_gpt_psk_offer_ticket.cpp` | Client PSK ticket-age/lifetime eligibility, binder verification, expired/hash-incompatible ticket filtering, and multi-ticket offer selection |
| `testcase_gpt_psk_offer_modes.cpp` | Server-decline fallback, psk_ke ServerHello, key-exchange-mode vector/message scope, and ticket SNI binding |
| `testcase_gpt_early_data.cpp` | Ordered dispatcher preserving the original 16 TLS 1.3 early-data scenario calls |
| `testcase_gpt_early_data_flow.cpp` | Fatal-reset/HRR cleanup, EndOfEarlyData state and record-sequence transition, and Application Data Finished-direction policy |
| `testcase_gpt_early_data_server.cpp` | Server-side EncryptedExtensions parsing/serialization, PSK selected-identity and ticket-permission checks, and early-data offer acceptance |
| `testcase_gpt_early_data_client.cpp` | Client-side PSK/early_data offer prerequisites, acceptance-parameter validation, bounded 0-RTT writes, and client protection activation |
| `testcase_gpt_early_data_buffer.cpp` | Dispatcher for in-flight and rejected TLS 1.3 early-data tests |
| `testcase_gpt_early_data_buffer_limits.cpp` | Incomplete ClientHello record fragmentation, coalesced ClientHello/0-RTT input, and pending ciphertext byte/record/callback buffer ceilings |
| `testcase_gpt_early_data_buffer_pending.cpp` | EncryptedExtensions decision, rejected in-flight data cleanup, and accepted coalesced/fragmented early-data delivery |
| `testcase_gpt_early_data_buffer_hrr.cpp` | HRR buffered-data draining, ClientHello/ClientHello2 discard-counter lifecycle, and HRR discard bounds |
| `testcase_gpt_early_data_buffer_rejected.cpp` | Rejected 0-RTT discard limits, trial decryption, and handshake-key record continuation |
| `testcase_gpt_renegotiation.cpp` | Dispatcher preserving the original TLS renegotiation scenario order |
| `testcase_gpt_renegotiation_signaling.cpp` | TLS 1.2 initial-handshake SCSV/renegotiation_info signaling, HelloRequest handling, and server-initiated ClientHello exchange |
| `testcase_gpt_renegotiation_ccs.cpp` | TLS 1.2 CCS transitions, pending-key activation, and independent directional cipher-suite changes |
| `testcase_gpt_renegotiation_policy.cpp` | TLS 1.2 local opt-in/default-off behavior, peer decline, RFC 5746 renegotiation_info binding, and preservation of established connection state until acceptance |
| `testcase_gpt_renegotiation_tls13_compatibility.cpp` | TLS 1.3 compatibility check that ignores the legacy TLS 1.2 renegotiation option |
| `testcase_gpt_renegotiation_negotiation_helpers.hpp` | Shared static-inline TLS renegotiation session and ClientHello fixtures |
| `testcase_gpt_renegotiation_composer.cpp` | TLS 1.2 composer refusal, client/server socket-send integration, server-initiated composer flow, and outbound reservation policy |
| `testcase_gpt_secure_prosumer.cpp` | Ordered from application queue lifecycle and transport disconnect to fatal-alert termination and TLS 1.2 unoffered-extension alert handling |
| `testcase_gpt_network_session_adapter.cpp` | TLS Adapter output FIFO/flush continuation, Windows IOCP and Linux preparation reentrancy outside the Session lock, TLS input error propagation, and close-after-flush ciphertext drain; five independent scenarios |
| `testcase_gpt_loopback_tcp_network_server.cpp` | TLS Network Server loopback and raw handoff, TLS-Accept shutdown/close retry, active-handshake failure cleanup, stop-signal retry, Windows Worker startup rollback, and Context retention after rollback close failure |
| `testcase_gpt_loopback_tcp.cpp` | Dispatcher-only TLS 1.3 loopback progression from lightweight application data through ticket/external-PSK/PHA success, protected-alert failures, and Finished retirement; no synthetic testcase boundary |
| `testcase_gpt_openssl_external_psk.cpp` | Independent OpenSSL TLS 1.3 external-PSK interop for SHA-256 and SHA-384, unknown-identity certificate fallback, Finished completion, and bidirectional Application Data |
| `testcase_gpt_openssl_type33.cpp` | Retained RFC 9973 type-33 OpenSSL diagnostic fixture; currently reports `not_supported` for stock OpenSSL 4.0.3 while preserving the original probe for a future capable peer |
| `testcase_gpt_loopback_tcp_pha.cpp` | Dispatcher-only progression through version/ticket/PSK prerequisites, PHA request, authenticated response, alert, and decline scenarios; no synthetic testcase boundary |
| `testcase_gpt_loopback_tcp_alert.cpp` | Production TLS 1.3 loopback handshake with missing server identity; verifies protected `no_certificate` alert delivery and clean handshake retirement |
| `testcase_gpt_loopback_tcp_lightweight.cpp` | Full TLS 1.3 loopback handshake with lightweight-session compaction, retained application/resumption secrets, bidirectional application data, and graceful close_notify |
| `testcase_gpt_loopback_tcp_external_psk.cpp` | Thirteen ordered loopback scenarios covering ordinary external PSK, exact SNI/ALPN match and client/server scope mismatch, unknown-identity certificate fallback, RFC 9973 type-33 positive/fallback/scope cases, HRR continuity, and the final bad-binder alert case; each invocation constructs fresh client/server/socket fixtures |
| `testcase_gpt_loopback_tcp_external_psk_bad_binder.cpp` | Recognized ordinary and RFC 9973 type-33 external-PSK identities with corrupted binders; verifies profile-specific fatal-alert delivery and uncommitted negotiation state |
| `testcase_gpt_loopback_tcp_pha_ticket.cpp` | TLS 1.3 full-handshake ticket issuance followed by ticket-backed resumption on a fresh loopback TCP connection; owns its ticket client and server-identity fixtures |
| `testcase_gpt_loopback_tcp_pha_policy.cpp` | PHA ClientHello TLS-version offer policy and ticket-backed PSK provenance gate for CertificateRequest composition |
| `testcase_gpt_loopback_tcp_pha_exchange.cpp` | Production loopback PHA request delivery, authenticated client response, unoffered-request alert, and explicit client decline flows |
| `testcase_gpt_loopback_tcp_pha_failure.cpp` | Two independently registered production network-server scenarios covering invalid PHA CertificateVerify and Finished, protected fatal-alert delivery, and accepted-session retirement; dispatcher adds no extra testcase boundaries |
| `testcase_gpt_loopback_tcp_finished.cpp` | Two independently registered TLS 1.3 Finished verification-failure scenarios covering protected alerts and client/server network-session retirement; dispatcher adds no extra testcase boundaries |
| `testcase_gpt_loopback_tcp_tls12.cpp` | Dispatcher-only TLS 1.2 progression through renegotiation, concurrent application sends, and network-server retirement; no synthetic testcase boundary |
| `testcase_gpt_loopback_tcp_tls12_concurrent_send.cpp` | Two concurrent TLS 1.2 server application sends over live TCP; verifies record serialization, wire order, payload integrity, and directional sequence counters |
| `testcase_gpt_loopback_tcp_tls12_renegotiation.cpp` | Four TLS 1.2 live loopback scenarios covering cipher-suite offer replacement, peer HelloRequest/refusal, and client/server-initiated full renegotiation with concurrent Application Data sends |
| `testcase_gpt_loopback_tcp_tls12_retirement.cpp` | Dispatcher-only ordering of peer-triggered, server-flight, and event-loop retirement feature groups; no synthetic testcase boundary |
| `testcase_gpt_loopback_tcp_tls12_retirement_peer.cpp` | Peer fatal-alert, response-timeout, and malformed ClientHello retirement over loopback TCP |
| `testcase_gpt_loopback_tcp_tls12_retirement_server_flight.cpp` | Server-flight callback failure, OS-level send failure, and short TCP write retirement |
| `testcase_gpt_loopback_tcp_tls12_retirement_event_loop.cpp` | Production network-event-loop session retirement and accepted-socket cleanup |
| `testcase_gpt_loopback_tcp_tls12_helpers.hpp` | Shared TLS 1.2 loopback session configuration and renegotiation ClientHello record fixtures |
| `testcase_gpt_loopback_tcp_tls13_client.hpp` | Shared TLS 1.3 loopback client fixture that signals ticket issuance, PHA request delivery, and fatal-alert receipt; helper only, no standalone testcase |
| `testcase_gpt_loopback_tcp_common.hpp` | Shared network-server retirement state, socket fixture, and callback |

A testcase belongs in the source that owns its protocol responsibility. Shared helpers stay in `common`; scenario tests are registered by their owning group. The negotiation dispatcher now follows a feature progression: ClientHello vector framing; pre-selection supported-version validation and fallback; TLS 1.2 cipher-suite/compression selection; TLS 1.3 PSK-hash versus suite-order selection; key-share generation/import; PQC preference and fallback; post-selection downgrade-sentinel validation; TLS 1.2/TLS 1.3/DTLS 1.2 handshake-message ordering; and composer/session-status integration. The version source exposes pre-/post-selection phases around the selection work, while the PSK-hash selection case lives beside the other cipher-suite selection tests. The pre-ServerHello ordering cases live in their own `testcase_gpt_negotiation_handshake_order.cpp`, so the version source contains only version-negotiation responsibilities. The record dispatcher calls the protection source's foundational-state phase before CBC MtE, then its TLS 1.3 protected-record phase afterward; this preserves the original scenario execution order while keeping the shared implementation helpers private to their translation unit. The ServerHello unoffered-version parser scenario is therefore kept in `negotiation`, not in `common`. The TLS 1.2 loopback dispatcher preserves the original five renegotiation/concurrent-send scenarios followed by seven server-retirement scenarios. The three identical TLS 1.2 peer/configuration helpers are defined once as `static inline` functions in `testcase_gpt_loopback_tcp_tls12_helpers.hpp`, preserving internal linkage in the renegotiation and retirement feature translation units; the network-server retirement state, socket fixture, and callback remain in `testcase_gpt_loopback_tcp_common.hpp`. The TLS 1.3 loopback dispatcher preserves the original 11-scenario order through PHA/ticket, PHA verification-failure/alert-retirement, and Finished verification-failure/retirement groups. Within the TLS 1.3 loopback group, the dispatcher runs ticket issuance/resumption, ordinary external-PSK and RFC 9973 type-33 handshakes, then the PHA policy and exchange scenarios in their established order. The PHA session-configuration helper is duplicated identically between the PHA policy and exchange translation units to retain `static` internal linkage; the ticket identity helper/client fixture and PHA socket fixture remain private to their owning translation units. The Finished fixture and helpers remain private to their feature translation unit. The common network-server retirement state, socket fixture, and callback remain in `testcase_gpt_loopback_tcp_common.hpp`.

3. The TLS directory's `CMakeLists.txt` explicitly globs top-level `.cpp` files and the listed `gpt/*` source/header subdirectories. New files in an existing listed directory are included after CMake reconfiguration; a new directory must be added to both glob lists and the include-directory list. Top-level `.yml` files are copied into the build tree's TLS testcase directory.
4. `testvector_pcap.cpp` opens the copied YAML files by their configured filenames. The ML-KEM TLS 1.3 vector is included only when `OPENSSL_VERSION_NUMBER >= 0x30500000L`.
5. The PCAP and peer-log files in the version-specific subdirectories document recorded experiments; they are not added as individual CTest targets by this directory's CMake configuration.

### 2.2 TLS and DTLS handshake construction

1. In `testcase_construct_tls.cpp`, helper routines create a `tls_record_handshake` and ask `tls_composer` to construct messages such as `ClientHello` and `ServerHello`.
2. The constructed handshake is added to the record, then serialized with `record.write(direction, bytes)`. The testcase harness records the returned status for the named construction step.
3. Other construction paths build records such as ChangeCipherSpec, EncryptedExtensions, and Certificate under the session's applicable state/protection conditions.
4. The DTLS 1.2 cases use `construct_record_fragmented`, which delegates publishing to the session's DTLS record publisher. The resulting fragments are sent through the supplied callback/traffic path.
5. Read these as selected construction and state-transition examples, not as proof that every legal handshake sequence or malformed-message case is covered.

### 2.3 RFC 8448 and selected TLS protocol paths

1. `sample.cpp` invokes the selected `testcase_rfc8448_*` routines for RFC 8448 TLS 1.3 examples.
2. The examples feed fixed handshake/record data through the relevant TLS processing functions and check selected decoded results, key-schedule values, transcript hashes, or status/state values where the source explicitly asserts them.
3. `testcase_pre_master_secret.cpp` attaches the SSL key-log importer to a TLS session, imports fixed traffic-secret lines, then processes a fixed sequence of client and server records, including handshake and application-data records.
4. `testcase_helloretryrequest.cpp` exercises a constructed ClientHello/ServerHello exchange with an enforced key-share group, then checks selected session-status bits and the expected HelloRetryRequest flow before continuing with the second ClientHello.
5. `testcase_alert.cpp` exercises selected alert processing. The precise assertion strength depends on each individual case; diagnostic output alone is not an expected-value check.

### 2.4 TLS 1.2 record protection and ML-KEM encoding

1. `testcase_tls12_aead.cpp` exercises selected TLS 1.2 record-protection cases using the test inputs and session state prepared by the source.
2. The TLS test entry point also calls the ML-KEM encoding testcase. This is a separate encoding path from the YAML PCAP replay.
3. Check the individual source assertions before interpreting a case as a known-answer comparison, a state/status check, or a diagnostic demonstration. The cipher-suite inventory is not a substitute for inspecting which inputs and assertions each testcase actually uses.

4. In the ChaCha20-Poly1305 case, the source derives TLS 1.2 key-block values from fixed master-secret and random inputs, compares the client write key and IV with fixed expected bytes, and decrypts captured client/server Finished records against expected plaintext handshake bytes. This is targeted evidence for those exact values and records, not a full-handshake interoperability test.

### 2.5 TLS 1.3 PSK, ticket, and early-data paths

The `sample.cpp` entry point invokes `testcase_gpt()`, which dispatches `testcase_gpt_psk()`, `testcase_gpt_psk_offer()`, `testcase_gpt_early_data()`, and `testcase_gpt_key_update()` in addition to negotiation, certificate, record, and session-ticket groups.

- The TLS 1.3 NewSessionTicket dispatcher runs wire/lifetime validation, independent ticket-cache and nonce checks, Finished/resumption-master lifecycle checks, then early-data/0-RTT integration. Its lifecycle module is separate from field validation so the Finished gates and resumption-secret derivation can be studied independently.
- The standalone PSK binder dispatcher follows a separate study path, reviewed against Source Revision 1149:
  ```text
  RFC 8448 known-answer vectors (SHA-256 / SHA-384)
      -> PSK ClientHello offer prerequisites
      -> valid ClientHello binder serialization
      -> malformed wire-offer rejection
      -> server ticket / identity / binder selection
      -> unknown-identity fallback and tampered-binder rejection
  ```
  Each stage is a separate testcase. The malformed-offer and server-selection stages each build and locate their own ClientHello fixture; neither depends on a preceding testcase's mutable context or result.
The HRR/PSK path can be read as a second handshake layered over the initial PSK offer:

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: ClientHello1 with PSK identities and binders
    S-->>C: HelloRetryRequest with selected cipher suite
    C->>C: Filter tickets by selected hash and preserve identity order
    C->>C: Recompute binders using the HRR transcript and truncated ClientHello2
    C->>S: ClientHello2 with filtered identities and recomputed binders
    S->>S: Validate selected identity index and binder
    alt PSK accepted
        S-->>C: ServerHello with selected identity
        S-->>C: EncryptedExtensions and Finished
    else PSK declined
        S-->>C: ServerHello for a full handshake
        S-->>C: EncryptedExtensions, Certificate, CertificateVerify and Finished
    end
```

`selected_identity` is a zero-based index into the PSK identities in the *current* ClientHello. After HRR, that means the filtered ClientHello2 vector, not the original ClientHello1 cache position. The tests therefore check ticket-hash filtering, identity order, selected-index mapping, binder validation, and PSK-mode/key_share consistency separately. HRR also rejects early-data acceptance: ClientHello2 omits `early_data`, and late in-flight 0-RTT records are handled by the configured discard budget.



- `testcase_gpt_psk_extension.cpp` covers PSK extension framing, message-context checks, key-exchange-modes vector validation, malformed lengths, EncryptedExtensions serialization rollback, and RFC 9973 type-33 empty-body/context validation, ClientHello/ServerHello companion-extension and early_data-exclusion checks, and rejection of server-known resumption-ticket identities.
- `testcase_gpt_psk_selection.cpp` covers TLS 1.3 resumption-ticket store CRUD/sharing, initial PSK selection consistency, external-PSK store/provisioning API lifecycle, ClientHello external identity/binder construction, server identity lookup and `ext binder` verification with SNI/ALPN scope checks and ServerHello/client validation, selected-identity and mode validation, unoffered cipher/mode rejection, suppression of unusable initial offers, RFC 9973 type-33 filtering of cached resumption identities, `psk_dhe_ke` enforcement before binder verification and during ServerHello selection, type-33 offer-marker continuity across HRR, and profile-specific bad-binder `illegal_parameter` versus ordinary external-PSK `decrypt_error`.
- `testcase_gpt_psk_handshake.cpp` covers PSK-selected server-flight composition, the PSK-only key schedule, and the HRR CertificateRequest gate.
- `testcase_gpt_psk_ticket.cpp` covers server/client ticket PSK derivation, restored-ticket resumption, and ticket-backed early-data selection/decline.
- `testcase_gpt_psk_binder.cpp` retains TLS 1.3 PSK binder encoding and known-answer vectors. The `testcase_gpt_psk_hrr_binder.cpp` dispatcher preserves the seven original HRR/binder scenarios across `testcase_gpt_psk_hrr_binder_transcript.cpp` (transcript-prefix and binder validation), `testcase_gpt_psk_hrr_binder_selection.cpp` (mixed-hash identity mapping and ClientHello2 identity filtering), and `testcase_gpt_psk_hrr_binder_flow.cpp` (HRR transcript transition, ClientHello2 validation, PSK decline/selection, and Finished-flight integration). Within the flow-selection integration, `testcase_gpt_psk_hrr_binder_flow_selection.cpp` owns successful PSK selection/decline and Finished completion, while `testcase_gpt_psk_hrr_binder_flow_rejections.cpp` owns retry-continuity rejection and early-data failure/cleanup paths. The `testcase_gpt_psk_hrr_suite.cpp` dispatcher preserves the four original HRR cipher-suite/PSK-hash scenario calls across `testcase_gpt_psk_hrr_suite_hash.cpp` (incompatible-hash rejection and client ticket suppression), `testcase_gpt_psk_hrr_suite_cache.cpp` (mixed-cache filtering and ClientHello2 identity/mode continuity), and `testcase_gpt_psk_hrr_suite_selection.cpp` (selected cipher-suite preservation and final ServerHello consistency).
- `testcase_gpt_psk_offer.cpp` remains the dispatcher and preserves the original 14-scenario execution order. Its feature sources separate fresh-session/HRR/early-data failure edges (`testcase_gpt_psk_offer_session.cpp`), ServerHello `selected_identity` encoding/range/ticket-hash validation (`testcase_gpt_psk_offer_selected_identity.cpp`), client ticket eligibility/binder/multi-ticket selection (`testcase_gpt_psk_offer_ticket.cpp`), and decline fallback/PSK-KE/key-exchange-mode/SNI behavior (`testcase_gpt_psk_offer_modes.cpp`).
- `testcase_gpt_early_data_flow.cpp` covers fatal-reset/HRR flow cleanup, EndOfEarlyData prerequisites/read validation and directional key-usage reset, plus Application Data Finished-direction policy.
- `testcase_gpt_early_data_server.cpp` covers server-side EncryptedExtensions failure cleanup and framing, selected-identity-zero and ticket-permission gates, early-data offer parsing, and consistency between serialized acceptance and session state.
- `testcase_gpt_early_data_client.cpp` covers the PSK prerequisite for offering early_data, validation of accepted ticket parameters, bounded 0-RTT writes, and activation of client-direction early-data protection.
- `testcase_gpt_early_data.cpp` is the ordered dispatcher; it calls all 18 scenario entry points in their documented order across the three feature translation units.
- `testcase_gpt_early_data_buffer_limits.cpp` checks incomplete TLS record fragmentation, coalesced ClientHello/0-RTT input, and pending-ciphertext byte/record/callback buffer limits. `testcase_gpt_early_data_buffer_pending.cpp` checks the EncryptedExtensions decision, rejected in-flight data cleanup, and release of accepted buffered plaintext only after the decision. `testcase_gpt_early_data_buffer_hrr.cpp` covers HRR carry-over/draining and the discard-counter lifecycle across a fresh ClientHello versus ClientHello2. `testcase_gpt_early_data_buffer_rejected.cpp` covers rejected-record byte/record discard bounds, trial decryption, and continuation into handshake-key-protected records.

These are source-level assertions in the registered testcase group. They do not establish that the tests were executed in this documentation audit or that every TLS 1.3 RFC requirement is implemented.

### 2.6 PCAP SIMPLE YAML vectors

The authoritative schema example is kept here because `testvector_pcap.cpp` is the consumer for this format. The following is valid YAML-shaped input; `string` and `hexstring` are explanatory placeholders, not literal values.

```yaml
testvector:
  - example: string
    schema: PCAP SIMPLE
    protocol: TLS
    secrets:
      - item: string
    items:
      - item: string
        dir: from_client
        connection: integer
        record: hexstring
```

1. The YAML runner dispatches each vector to the handler registered as `PCAP SIMPLE`.
2. The handler reads `protocol`. `TLS` creates a TLS session; `DTLS` creates a DTLS session. Any other value causes an assertion and stops processing that vector.
3. The handler clears the shared SSL key-log importer, attaches it to the new session, and imports each `secrets[].item` line when a secrets sequence is present.
4. It processes `items` in their listed order. Each item's `dir` must be `from_client` or `from_server`; an invalid value causes an assertion and ends that item's loop. `record` is Base16-decoded; an empty decoded record is skipped.
5. Each non-empty record is passed to `dump_record` with the selected direction. After processing, the handler checks for fatal alerts; `certificate_unknown` is explicitly exempted, while another fatal alert marks the testcase failed and stops the vector.
6. The runner currently loads `testvector_pcap_tls13.yml`, `testvector_pcap_tls12.yml`, `testvector_pcap_http.yml`, and `testvector_pcap_dtls12.yml`. It conditionally loads `testvector_pcap_tls13_mlkem.yml` with the OpenSSL version guard noted above.

Field meanings:

- `example` identifies the vector/testcase.
- `schema` selects the `PCAP SIMPLE` handler.
- `protocol` selects `TLS` or `DTLS`.
- `secrets` is an optional sequence of key-log-style secret lines.
- `items` is an ordered sequence of records; each record has a label (`item`), peer direction (`dir`), and hexadecimal bytes (`record`).

The handler does not enforce a separate full schema contract beyond the checks described above. In particular, an empty decoded record is skipped, and a vector's successful completion is not a byte-for-byte comparison of a full PCAP file against a newly captured network run.

### 2.7 Recorded experiment inventories

The following subdirectories retain their original inventory role: each README maps captures to the corresponding client/server logs and records useful experiment conditions. These are not rewritten as executable testcase procedures.

- [Developer Notes - TLS 1.2](tls12/README.md) — TLS 1.2 captures, peer logs, and selected record-protection/renegotiation experiments.
- [Developer Notes - TLS 1.3](tls13/README.md) — TLS 1.3 captures, selected AEAD and key-exchange variants, and a handshake-failure capture.
- [Developer Notes - DTLS 1.2](dtls12/README.md) — DTLS 1.2 captures, peer logs, and MTU-related experiments.
- [Developer Notes - HTTP over TLS](http/README.md) — HTTP/1.1, HTTP/2, trial-server, and curl capture inventory.
- [Developer Notes - Linux TLS](linux/README.md) — Linux loopback experiment conditions, commands, and peer diagnostics.

Where supplied, `sslkeylog` data contains session secrets used to decrypt the corresponding controlled captures. It is sensitive test material, not a general-purpose fixture to publish or reuse outside its intended test context. A capture and its associated peer logs document that recorded run only.

## 3. Evidence

### 3.1 Source-level verification paths

The diagrams below distinguish explicit expected-value comparisons from return-status checks and diagnostic output. They summarize the paths present in the source; they do not claim exhaustive coverage.

#### TLS 1.2 AEAD known-value path

```text
testcase_tls12_aead.cpp
  -> fixed cipher suite + client/server randoms + master secret
  -> tls_protection::calc_keyblock(...)
  -> compare client_key and client_iv with expected bytes
  -> decrypt selected encrypted client/server Finished records
  -> compare plaintext bytes with expected handshake encodings
```

**Assertion strength:** this case contains explicit comparisons for selected key-block outputs and decrypted Finished-message bytes. It does not independently prove all TLS 1.2 cipher suites, all nonce/AAD combinations, or all handshake transitions.

#### TLS/DTLS record construction

```text
testcase_construct_tls.cpp / DTLS construction sources
  -> create tls_session and record
  -> tls_composer constructs handshake message
  -> append handshake to record
  -> record.write(direction, bytes)
  -> testcase status check
```

**Assertion strength:** construction helpers record the returned status. Only cases with additional explicit assertions on bytes, state, secrets, or transcript hashes support those stronger claims; a successful write status alone does not prove the serialized bytes match a protocol known-answer vector.

#### RFC 8448, secret and transcript checks

```text
fixed RFC trace / key-log secret inputs
  -> feed record or handshake bytes into TLS session
  -> selected session/key-schedule processing
  -> where asserted:
       secret == Base16-decoded expected secret
       transcript hash == expected digest
       decoded values / flow / status == expected value
  -> testcase assertion
```

**Assertion strength:** the source includes exact comparisons for selected secrets and transcript hashes, plus selected state/status checks. These assertions apply only to the particular traces and values checked by each testcase.

#### HelloRetryRequest flow

```text
ClientHello with enforced initial key-share group
  -> server-side session consumes ClientHello
  -> assert selected ClientHello status
  -> server constructs retry response
  -> assert HelloRetryRequest flow and ServerHello status
  -> client sends second ClientHello with requested group
  -> assert subsequent server status and expected flow
```

**Assertion strength:** the testcase checks selected session-status bits and the expected flow transition for this constructed scenario. It does not prove every HelloRetryRequest negotiation combination.

#### TLS 1.3 in-flight early-data buffering

The server cannot decide whether 0-RTT data is accepted until it processes EncryptedExtensions. Records that arrive while that decision is pending are bounded and held separately from application delivery:

```mermaid
flowchart TD
    INPUT["TCP input chunks"] --> FRAME["Reassemble complete TLS records"]
    FRAME --> CH["Parse ClientHello and PSK offer"]
    CH --> PENDING["Buffer in-flight 0-RTT ciphertext"]
    PENDING --> BOUNDS["Enforce byte, record-count, and hard buffer limits"]
    BOUNDS --> EE{"EncryptedExtensions decision"}
    EE -->|early_data accepted| RELEASE["Decrypt and deliver buffered application data"]
    EE -->|rejected or HRR| DISCARD["Discard under bounded byte/record budget"]
    RELEASE --> HANDSHAKE["Continue handshake"]
    DISCARD --> HANDSHAKE
```

A fragmented TLS record is not parsed as a complete record until its header and body are available. Acceptance releases buffered plaintext only after EncryptedExtensions; rejection and HRR follow the discard path, with HRR also requiring the second ClientHello to omit early_data.

#### TLS 1.3 PSK and early-data verification

The PSK/early-data group is registered through `testcase_gpt()` and includes explicit checks beyond a successful parser return:

- Ticket PSKs and binders are compared against fixed expected values or round-trip derivations; HRR and ClientHello2 binder transcript paths are exercised.
- ServerHello `selected_identity` is checked for wire length, offered-index range, PSK mode/key_share compatibility, and cipher-suite hash compatibility.
- Early-data acceptance is checked against identity zero and ticket metadata, including the negotiated ALPN/version/cipher suite and the ticket's maximum early-data allowance.
- Pending early-data records are buffered until EncryptedExtensions, then released only after acceptance; rejected data is discarded under the configured discard budget. HRR-specific buffered-data handling is also exercised.
- The secure-prosumer tests explicitly exercise the default/configured pending ciphertext byte limits and the fixed record-count-derived hard ceiling, including overflow and session reset.

These assertions cover the listed source scenarios only; they are not a complete TLS 1.3 conformance proof.

#### PCAP SIMPLE vector replay

```text
testvector_pcap_*.yml
  -> yaml_testcase dispatch: schema "PCAP SIMPLE"
  -> protocol -> create TLS/DTLS session
  -> import optional SSL key-log secrets
  -> each item: direction + Base16 record bytes
  -> dump_record(session, direction, record)
  -> inspect session alerts
  -> fatal alert other than certificate_unknown -> failed testcase
```

**Assertion strength:** protocol/direction validation and fatal-alert handling are explicit checks. The handler skips empty decoded records and does not compare the entire PCAP with a separately generated capture. Do not interpret a vector's presence as proof that every contained handshake property is independently asserted.

### 3.2 Runtime report and verification path

The supplied [Test Report Snapshot](../test-report-status.md) records the `tls` group as **17,664 pass, 1 expt, 0 fail, 0 skip, 0 triv**. The associated run context is Revision 1104 on MinGW64/GCC using CTest. The report files do not independently identify the tested source commit, exact GCC version, or complete build configuration; treat this as group-level evidence for the supplied snapshot, not as a verified result for every individual testcase or the current source revision.

The documentation change did not execute tests. The source diagrams above describe inspected execution and assertion paths; they are not a new runtime result. When recording a new run, retain the source revision/commit, OS/compiler, build configuration, CTest command, date, and report archive context.

### 3.3 Verification boundaries

- The [TLS Testcase Study Map](test.md) organizes study by protocol feature and cross-references the current RFC 9846 baseline, while retaining the former checklist as historical context. Its RFC references guide study; they do not establish implementation coverage or a passing testcase.
- The [Developer Notes - TLS cipher-suite inventory](cipher-suites.md) is an inventory, not proof that every listed suite has a dedicated known-answer test.
- The [Developer Notes - TLS and DTLS packet-capture index](packet-capture.md) and version-specific capture inventories document selected observed runs; they do not establish universal interoperability.
- The [Developer Notes - TLS 1.3 handshake-flow sketch](tls13-flow.md) is a message-order study aid, not verification evidence.
- TLS/DTLS source coverage does not imply QUIC coverage; QUIC is tracked separately.

## 4. Relationships

- [Network testcase group](../net/README.md) — sibling protocol-test documentation pattern and related HTTP components.
- [TLS SDK implementation](../../../sdk/net/tls/README.md) — TLS/DTLS session, record, and handshake implementation.
- [OpenSSL-backed network adapters](../../../sdk/net/basic/openssl/README.md) — adapters used in some recorded peer experiments.
- [Cryptographic SDK](../../../sdk/crypto/README.md) — cryptographic primitives and key operations used by TLS paths.
- [QUIC testcases](../quic/README.md) — separate transport and packet verification.
- [HTTP testcases](../net/http/README.md) — HTTP framing and protocol components related to HTTP-over-TLS captures.
- [Test Report Snapshot](../test-report-status.md) — aggregate results and provenance limits.

- TLS testcase implementation sources: `sample.cpp`

## 5. References

- RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3.
- RFC 5246 — The Transport Layer Security (TLS) Protocol Version 1.2.
- RFC 9147 — The Datagram Transport Layer Security (DTLS) Protocol Version 1.3.
- [TLS 1.3 walkthrough](https://tls13.xargs.org/)
- [TLS 1.2 walkthrough](https://tls12.xargs.org/)
- [DTLS walkthrough](https://dtls.xargs.org/)
- [RFC 8448 — Example Handshake Traces for TLS 1.3](https://www.rfc-editor.org/rfc/rfc8448)


## 6. Developer Notes

These pages preserve study notes, historical checklists, capture inventories, and protocol-flow aids. They are intentionally separate from the executable testcase description above: use them when investigating a particular suite, recorded experiment, handshake sequence, or historical TODO. Their contents are supporting context, not standalone evidence that a current testcase passes.

- [Developer Notes - TLS cipher-suite inventory](cipher-suites.md) — cipher-suite identifiers and caveats about interpreting inventory as test coverage.
- [Developer Notes - TLS and DTLS packet-capture index](packet-capture.md) — capture locations, peer logs, inspection workflow, and key-log handling cautions.
- [TLS Testcase Study Map](test.md) — feature-oriented study progression, RFC 9846 clause references, and a preserved historical checklist.
- [Developer Notes - TLS handshake construction and observation notes](test-construct-tls-routine.md) — reference message sequences and historical OpenSSL experiment commands.
- [Developer Notes - TLS 1.3 handshake-flow sketch](tls13-flow.md) — compact 1-RTT and 0-RTT message-order orientation.

The version-specific subdirectory inventories remain under their own `Developer Notes - ...` READMEs and are linked in [How §2.6](#26-recorded-experiment-inventories).
