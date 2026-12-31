## Publication

```text
hotplace source tree
Edition 2 · Revision 1165
Source base : Revision 1165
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

The automated Trial-to-Trial loopback split is explicit: `test_tls13_full_handshake_new_session_ticket_over_loopback_tcp()` completes a full handshake, receives a NewSessionTicket, and resumes on a fresh TCP connection with ticket-backed resumption PSK. `testcase_gpt_loopback_tcp_external_psk()` dispatches the live external-PSK scenarios, including ordinary PSK-only selection, RFC 9973 type 33, unknown-identity fallback, SNI/ALPN scope, HRR continuity, and bad-binder Alert delivery. These production socket tests do not substitute for the independent OpenSSL peer tests or the OpenSSL CLI procedure.

The server-side ALPN regression set is registered through the GPT interoperability dispatchers. `testcase_gpt_tls_backend_cross_interop.cpp` uses an OpenSSL client against a Trial TLS server to verify selection and fatal `no_application_protocol` delivery in TLS 1.2 and TLS 1.3, including the no-strict fixture cases. `testcase_gpt_http_server_client_cross_interop.cpp` drives the HTTP server builder with a Trial adapter and verifies that HTTP/1.1-only and HTTP/2-only protocol mismatches fail before HTTP request dispatch. These are Trial server-side checks; client-side validation of a server-selected protocol is tracked separately.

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

### 2.1 Test dispatch and inputs

1. The testcase entry point in `sample.cpp` initializes the shared testcase harness, logger, command-line options, and OpenSSL support.
2. In the normal test mode, it runs resource validation; TLS 1.3, TLS 1.2, and DTLS walkthroughs; selected RFC 8448 examples; pre-master-secret processing; TLS 1.2 AEAD and ML-KEM encoding; the `testcase_gpt()` group (including Finished, session retention, KeyUpdate, PSK, ticket, binder, HRR and early-data cases); YAML record replay; HelloRetryRequest and alert cases; and TLS/DTLS record-construction tests.

The [TLS GPT Testcase Study Guide](gpt/README.md) documents the current measured group order, representative testcase sources, and directory map. This page focuses on protocol flows and the inputs used by the broader TLS testcase target.

TLS 1.3 handshake protection changes at the ServerHello boundary. HelloRetryRequest is a special branch: ClientHello2 remains plaintext, but the final ServerHello closes that retry window and subsequent handshake messages require protection.

```text
TLS 1.3 handshake protection
  ClientHello1 (plaintext)
        |
        +-- HelloRetryRequest --> ClientHello2 (plaintext retry window)
        |                               |
        +-------------------------------+
                        |
                 Final ServerHello
                        |
          activate directional handshake keys
                        |
          EncryptedExtensions and later
             handshake messages protected

Later plaintext ClientHello / ServerHello
        |
        v
     reject
        |
        v
keep active protection; reset only invalid handshake cursors
```

The KeyUpdate suite is a separate TLS 1.3 post-handshake study path. Its 13 independently dispatched scenarios move from payload and sender prerequisites through record framing, directional traffic-secret changes, failure atomicity, request/response coordination, and finally PHA transcript continuity:

```text
KeyUpdate
  decode payload + check Finished prerequisite
                 |
                 v
  check final plaintext record / protected receive framing
                 |
                 v
  derive next traffic secret for one direction
                 |
                 v
  activate key/IV and reset that direction's sequence
                 |
                 v
  enforce per-generation usage limits
                 |
        failure / malformed record?
             /             \
           yes              no
            |                |
 retain prior state     continue traffic
            |
            v
 coordinate request_update / peer response order
            |
            v
 preserve independent PHA transcript
```

KeyUpdate is directional: updating one traffic direction must not rotate the opposite direction. A successful receive transition derives and activates the next read traffic material only after the KeyUpdate record is authenticated and accepted; malformed input or activation failure must not partially commit the new generation. The request bit asks the peer to send its own KeyUpdate, so the response is a separate directional transition rather than an implicit simultaneous key change.

### TLS 1.2 renegotiation and signature-policy study paths

TLS 1.2 renegotiation is not enabled merely because a peer sends a new ClientHello. The tests separate local opt-in, RFC 5746 support negotiated by the original handshake, and the verify_data binding carried by the renegotiation ClientHello. Once accepted, the old directional record keys remain active until each peer's ChangeCipherSpec independently activates its pending keys.

```text
TLS 1.2 renegotiation
  established connection
          |
          v
  local renegotiation enabled?
       /           \
     no             yes
     |               |
 decline        secure renegotiation negotiated?
 no_renegotiation     /          \
                    no            yes
                    |              |
                 decline     HelloRequest or ClientHello
                                   |
                                   v
                   validate renegotiation_info against
                       prior Finished verify_data
                                   |
                                   v
                         new TLS 1.2 handshake
                         under existing record keys
                                   |
                                   v
                     Client CCS -> client keys active
                                   |
                                   v
                     Server CCS -> server keys active
                                   |
                                   v
                        both Finished complete
                                   |
                                   v
                         established traffic
```

The TLS 1.3 compatibility case is intentionally separate: setting the legacy TLS 1.2 option must not add `renegotiation_info` or create a post-handshake renegotiation path.

Signature offers are also direction- and message-context-specific. The TLS 1.2 ServerKeyExchange checks the ClientHello offer (or the applicable default when the extension is absent). TLS 1.3 keeps the ClientHello offer for server CertificateVerify separate from the signature_algorithms list in CertificateRequest, which constrains the client's CertificateVerify response:

```text
Signature policy
  ClientHello.signature_algorithms
              |
              v
  server authentication signature policy
       |                     |
       v                     v
  TLS 1.2 SKE         TLS 1.3 server CertificateVerify

  TLS 1.3 CertificateRequest.signature_algorithms
              |
              v
  client CertificateVerify selection

ClientHello offer does not replace CertificateRequest policy.
```

The negotiation suite is also ordered as a study path, from wire invariants to stateful selection:

```text
ClientHello: supported_groups + initial key_share
                         |
                         v
                negotiated TLS version
                   /            \
                TLS 1.2         TLS 1.3
                  |               |
       filter TLS 1.3-only       mutual PQC group
          and PQC groups?         after local capability?
                  |              /          \
           mutual group?        yes          no
             /     \             |            |
           yes      no      highest-priority  mutual classical?
            |        |       mutual PQC        /      \
       key exchange  handshake_failure         yes     no
                                                |       |
                                         classical     handshake_failure
                                         fallback
                                                |
                                                v
                              selected group already in key_share?
                                       /             \
                                     yes              no
                                      |                |
                                 ServerHello      HelloRetryRequest
                                                       |
                                                       v
                                            ClientHello2 key_share
                                                       |
                                                       v
                                                  ServerHello
```

For TLS 1.3 group selection, `supported_groups` describes the peer's supported set while `key_share` carries only the public shares actually sent in ClientHello1. Version eligibility and local cryptographic capability are applied before group selection. The server prefers the highest-priority mutually supported PQC group; if no PQC group is mutually available, it can fall back to a mutually supported classical group. If the selected group has no initial share, HRR requests that group and ClientHello2 supplies its share. `testcase_gpt_negotiation_key_share.cpp` separately demonstrates local key-generation failure propagation, EC/XDH peer-key validation, and the distinction between active-handshake processing and explicit passive-capture parsing. This diagram summarizes the testcase progression, not a replacement for the protocol's normative rules.

#### Handshake-message ordering before ServerHello

The first server handshake message expected after ClientHello is ServerHello. The tests keep the protocol-specific server flights separate and check that a different server message cannot skip the boundary. TLS 1.2 HelloRequest is a distinct renegotiation exception; DTLS 1.2 has its own pre-ServerHello HelloVerifyRequest cookie exchange.

```text
ClientHello
    |
    v
next server handshake message?
    |
    +-- ServerHello ----------------------> continue
    |
    +-- DTLS 1.2 HelloVerifyRequest ------> validate cookie
    |                                      |
    |                                      v
    |                              ClientHello with cookie
    |                                      |
    |                                      +--> expect server message again
    |
    +-- other server handshake message --> fatal unexpected_message

After ServerHello:
  TLS 1.2: optional Certificate -> optional ServerKeyExchange
            -> optional CertificateRequest -> ServerHelloDone
  TLS 1.3: EncryptedExtensions -> optional CertificateRequest
            -> Certificate / CertificateVerify -> Finished
```

#### Post-Handshake Authentication lifecycle

Post-Handshake Authentication is separate from the main handshake's optional CertificateRequest. The server's request carries a context that the client must echo in its Certificate response. A non-empty Certificate is followed by CertificateVerify and Finished; an empty Certificate is an explicit decline, so CertificateVerify is not sent. The request context remains pending until the response Finished completes the exchange.

```text
TLS 1.3 post-handshake authentication
  application traffic active
          |
          v
  ClientHello offered post_handshake_auth?
       /             \
     no               yes
     |                 |
 reject request    server sends CertificateRequest
                       (unique request_context)
                              |
                              v
                     client Certificate echoes context
                              |
                     certificate list empty?
                       /           \
                     yes            no
                      |              |
                decline auth    CertificateVerify
                      \              /
                                   /
                        client Finished
                              |
                              v
                 complete matching pending context
                              |
                              v
                    application traffic resumes
```

The tests also keep each outstanding request's signature_algorithms policy associated with its own context. Session reset and fatal-alert cleanup retire pending PHA state; an empty Certificate does not authorize a following CertificateVerify.

#### HelloRetryRequest with PSK selection and decline

The HRR path preserves the original ClientHello identity snapshot and transcript transition. ClientHello2 must supply the requested key share and recompute its binder. The final ServerHello decides whether the connection continues with the selected PSK schedule or discards the provisional PSK and continues with the full-handshake schedule.

```text
ClientHello1: key_share + optional PSK
              |
              v
       HelloRetryRequest
              |
              v
 retain ClientHello1 PSK identity snapshot
 and HRR transcript
              |
              v
 ClientHello2: requested key_share + recomputed binder
              |
              v
       Final ServerHello
              |
         PSK selected?
          /       \
        yes        no
         |          |
  PSK key schedule  discard provisional resumption_early
  continue          |
         |          v
  main-handshake    derive zero-PSK full-handshake secrets
  CertificateRequest     |
  prohibited             v
                    CertificateRequest may be used
                    when configured
```

The separate RFC 9973 flight tests distinguish ordinary external PSK (PSK-only server flight) from the negotiated type-33 profile (server Certificate and CertificateVerify, with optional client authentication). A local type-33 opt-in alone is not treated as a negotiated profile.

#### TLS 1.3 NewSessionTicket and resumption path

A TLS 1.3 ticket is issued only after the authenticated handshake state permits it. The client validates the ticket fields, derives a PSK from the resumption master secret and ticket nonce, and stores the ticket with its own metadata. A later connection offers ticket identities and binders; early-data permission is a per-ticket allowance, not a record-size limit.

```text
Server Finished + Client Finished authenticated
                    |
                    v
             issue NewSessionTicket
                    |
                    v
      validate lifetime, identity, extensions,
             and resumption secret
                    |
                    v
     derive ticket PSK from resumption secret + nonce
                    |
                    v
 cache identity, PSK, age_add, lifetime, SNI/ALPN,
             early-data allowance
                    |
                    v
 new connection offers ticket identity + binder
                    |
                    v
      eligible identity and valid binder?
             /                 \
           no                   yes
           |                     |
 decline PSK; continue       select ticket PSK
 certificate handshake           |
                                 v
                   early_data offered and allowed?
                         /                \
                       yes                 no
                        |                   |
              apply this ticket's     continue without
              max_early_data_size          0-RTT
                        \                 /
                         resumed handshake
```

The cache tests retain multiple tickets independently, including each nonce-derived PSK and its SNI/ALPN/lifetime/age metadata. The early-data allowance is stored with the matching identity; it is distinct from the TLS 1.3 `record_size_limit`, which applies to the complete TLSInnerPlaintext.

#### TLS 1.2 signature_algorithms policy path

The focused TLS 1.2 tests follow the offer from ClientHello parsing through ServerKeyExchange verification and the next-ClientHello reset. A well-formed vector is a sequence of complete two-byte `SignatureAndHashAlgorithm` pairs; the tests reject empty, odd, truncated, and trailing-byte encodings. When the extension is absent, the TLS 1.2 default policy applies rather than a stale offer from an earlier ClientHello.

```text
TLS 1.2 signature_algorithms
  ClientHello
      |
      v
signature_algorithms present?
    /             \
  yes              no
   |                |
parse complete      use TLS 1.2 default
2-byte pairs        policy
   |                |
well formed?        |
 /       \          |
no        yes       |
 |          |       |
decode_error  current offered signature pairs
                  |
                  v
       ServerKeyExchange signature
                  |
                  v
 allowed by offer/default, suite, key,
 and local policy?
       /                  \
     no                    yes
     |                      |
 invalid pair ->         accept and advance
 illegal_parameter      handshake state
 deprecated scheme
 -> insufficient_security
                             |
                             v
                       next ClientHello
                             |
                             v
                 replace offer; omission clears
                       stale offered pairs
```

Each ServerKeyExchange reader variant creates a fresh session, so its offer, alerts, and handshake status are independent. The test key is shared only as immutable signing input. The writer cases separately verify scheme selection and certificate/private-key alignment, including RSA-PSS/PSS coexistence and the missing-certificate failure path.

The diagram is a learning outline, not a promise that every optional message appears in every handshake. TLS 1.2 Certificate is present for certificate-authenticated suites and may be absent for PSK/anonymous suites; ServerKeyExchange depends on the selected key-exchange suite, and CertificateRequest appears only when client authentication is requested. TLS 1.3 certificate authentication is absent from PSK-only handshakes. The focused ordering tests also distinguish a peer protocol violation from local API misuse: peer input in the wrong direction produces fatal `unexpected_message`, while an invalid local write returns `invalid_parameter` without sending an alert or resetting the session. Typed handlers enforce their own protocol and handshake prerequisites; the unknown-message fallback prevents an unhandled message from bypassing the same boundary.

#### Finished verification and record-protection transition

Finished is both an authentication checkpoint and a record-layer state boundary. The tests separate the protocol-version-specific effects so a reader can see which state changes only after successful verification:

```text
Receive Finished
      |
      v
check direction + handshake prerequisites
      |
      v
calculate expected verify_data from transcript
and Finished key
      |
      v
verify_data valid?
   /          \
 no            yes
 |              |
reject; do not  TLS 1.3?
commit state      /       \
               yes        TLS 1.2
                |           |
 activate app traffic   commit Finished;
 secret for direction   preserve record sequence
                |           |
 reset direction's      keep new ticket pending
 record sequence        until Server Finished
 to zero                authenticated
                \          /
                 continue application traffic
```

For TLS 1.3, the client and server directions cross the handshake-to-application epoch independently; processing one Finished must not switch the opposite direction early. TLS 1.2 does not perform that TLS 1.3 traffic-secret epoch transition at Finished. Its session-ticket tests separately verify that a received ticket is staged and only published after Server Finished authentication. Post-Handshake Authentication Finished uses the client application traffic secret and its own PHA response context.

#### Record-size limits and TLSInnerPlaintext accounting

The tests distinguish the protocol's record-size ceiling, the peer-negotiated record_size_limit, and the TLS 1.3 early-data allowance. They count different byte ranges:

```text
Application Data
       |
       v
TLSInnerPlaintext
(content + inner content type + padding)
       |
       v
check negotiated record_size_limit
       /                 \
 within                 too large
   |                       |
encrypt + serialize     reject before encryption
record                  and sequence consumption

Early-data accounting:
  count application content bytes only
```

For TLS 1.3, record_size_limit applies to the complete TLSInnerPlaintext, including its inner content-type byte and padding. The NewSessionTicket max_early_data_size accounting is different: it counts application-data content and excludes the inner content type and padding. Keeping these quantities separate prevents a padded record from consuming more early-data allowance than its application payload.

### Live transport study path

The transport tests progress from the secure-prosumer boundary to complete loopback handshakes. The TLS 1.3 path first establishes a successful connection and ticket/PSK/PHA behavior, then exercises authentication failures and protected-alert delivery. The TLS 1.2 path covers renegotiation and concurrent application sends before testing peer, callback, and transport-driven session retirement.

```text
Secure prosumer
(queue / disconnect / fatal alert)
       |
       v
TLS 1.3 loopback
       |
       v
full handshake + fresh-connection ticket resumption
       |
       v
external PSK (scope / fallback / RFC 9973 / HRR)
       |
       v
post-handshake authentication
       |
       v
Finished / PHA failures + protected alerts
       |
       v
TLS 1.2 loopback
       |
       v
renegotiation + concurrent application sends
       |
       v
peer alert / timeout / malformed input / send failure
       |
       v
Network event-loop Session retirement
```

### Scenario independence

Each scenario creates the Session and mutable protocol fixtures it needs. Independent cases do not depend on negotiated state, alerts, counters, keys, tickets, or return values left by earlier cases. Multi-step transitions intentionally share state within that one scenario.

Any worker started by a scenario completes before the scenario returns. Mutable process-wide state used by a case is restored after the case so later scenarios begin from their own inputs.

### GPT testcase study guide

The GPT scenarios are grouped by protocol concern, from negotiation and record processing through tickets, post-handshake behavior, and live transport integration. The [TLS GPT Testcase Study Guide](gpt/README.md) contains the current dispatcher order, protocol path, representative testcase links, and directory map. This overview avoids duplicating a long per-translation-unit inventory.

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
- The standalone PSK binder dispatcher follows a separate study path, 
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

```text
Client                                      Server
  |                                            |
  |-- ClientHello1 (PSK identities/binders) -->|
  |                                            |
  |<-- HelloRetryRequest (selected suite) -----|
  |                                            |
  | filter tickets by selected hash/order      |
  | recompute binders using HRR transcript     |
  | and truncated ClientHello2                 |
  |                                            |
  |-- ClientHello2 (filtered identities) ----->|
  |                                            | validate selected identity
  |                                            | and binder
  |                                            |
  |<-- PSK accepted: ServerHello + Finished ---|
  |                                            |
  |  or                                        |
  |                                            |
  |<-- PSK declined: full certificate flight --|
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

- [TLS 1.2 captures](pcap/tls12/README.md) — TLS 1.2 captures, peer logs, and selected record-protection/renegotiation experiments.
- [TLS 1.3 captures](pcap/tls13/README.md) — TLS 1.3 captures, selected AEAD and key-exchange variants, and a handshake-failure capture.
- [DTLS 1.2 captures](pcap/dtls12/README.md) — DTLS 1.2 captures, peer logs, and MTU-related experiments.
- [HTTP over TLS captures](pcap/http/README.md) — HTTP/1.1, HTTP/2, trial-server, and curl capture inventory.
- [Linux TLS captures](pcap/linux/README.md) — Linux loopback experiment conditions, commands, and peer diagnostics.

Where supplied, `sslkeylog` data contains session secrets used to decrypt the corresponding controlled captures. It is sensitive test material, not a general-purpose fixture to publish or reuse outside its intended test context. A capture and its associated peer logs document that recorded run only.

## 3. Evidence

### Cross-platform regression snapshot

The user supplied full `test-tls` results at exact source HEAD `d9b83e030154c2d307c441b29b587d2dbe2df117`:

| Environment | PASS | EXPT | SKIP |
|---|---:|---:|---:|
| Windows / MINGW64 | 38,132 | 2 | 1 |
| Linux | 38,109 | 2 | 1 |

The supplied summaries report no test failures. The two EXPT entries and one SKIP remain part of the testcase classification; they are not converted into ordinary PASS cases. The top-five timing sample includes the bounded OpenSSL-server / Trial-client TLS connect timeout, the expected timeout when a TLS 1.2 peer does not answer HelloRequest, and platform-specific TLS-accept/server-shutdown coverage. This is a TLS unit/regression result, not a post-restart applet interoperability result and not evidence that the separate Network testcase target passed at this HEAD.



### Source-level coverage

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

```text
TCP input chunks
       |
       v
reassemble complete TLS records
       |
       v
parse ClientHello and PSK offer
       |
       v
buffer in-flight 0-RTT ciphertext
       |
       v
enforce byte / record-count / hard limits
       |
       v
EncryptedExtensions decision
       /                       \
 early_data accepted        rejected or HRR
       |                       |
 decrypt and deliver       discard under bounded
 buffered application     byte / record budget
 data                         |
       \                       /
        \                     /
             continue handshake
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

### Verification boundaries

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

- TLS testcase implementation sources: `sample.cpp`

## 5. References

- RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3.
- RFC 5246 — The Transport Layer Security (TLS) Protocol Version 1.2.
- RFC 9147 — The Datagram Transport Layer Security (DTLS) Protocol Version 1.3.
- [TLS 1.3 walkthrough](https://tls13.xargs.org/)
- [TLS 1.2 walkthrough](https://tls12.xargs.org/)
- [DTLS walkthrough](https://dtls.xargs.org/)
- [RFC 8448 — Example Handshake Traces for TLS 1.3](https://www.rfc-editor.org/rfc/rfc8448)


### Related study notes

These pages provide supporting protocol inventories, capture examples, and message-flow explanations.

- [Developer Notes - TLS cipher-suite inventory](cipher-suites.md) — cipher-suite identifiers and caveats about interpreting inventory as test coverage.
- [Developer Notes - TLS and DTLS packet-capture index](packet-capture.md) — capture locations, peer logs, inspection workflow, and key-log handling cautions.
- [TLS Testcase Study Map](test.md) — feature-oriented study progression and RFC 9846 clause references.
- [Developer Notes - TLS handshake construction and observation notes](test-construct-tls-routine.md) — reference message sequences and OpenSSL experiment procedures.
- [Developer Notes - TLS 1.3 handshake-flow sketch](tls13-flow.md) — compact 1-RTT and 0-RTT message-order orientation.

The version-specific subdirectory inventories remain under their own `Developer Notes - ...` READMEs and are linked in [How §2.6](#26-recorded-experiment-inventories).
