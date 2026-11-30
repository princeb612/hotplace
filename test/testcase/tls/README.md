## Publication

```text
hotplace source tree
Edition 2 · Revision 1107
Source base : Revision 1132
Documented with GPT-6
— testcase inputs, procedures & verification
```

# TLS and DTLS Testcases

## 1. What

`test/testcase/tls/` is the TLS/DTLS testcase group. Its entry point, `sample.cpp`, registers tests for TLS 1.2 and TLS 1.3 processing, DTLS construction and fragmentation, selected RFC 8448 handshake traces, pre-master/traffic-secret handling, TLS 1.2 AEAD record protection, ML-KEM encoding, alerts, HelloRetryRequest, TLS 1.3 ticket/PSK binder and early-data behavior, and YAML-driven record replay.

This directory is not one end-to-end network interoperability test. Most executable cases drive implementation APIs with constructed or captured record bytes; separate subdirectories preserve packet captures and client/server debug logs from particular experiments.

The YAML-backed path uses the `PCAP SIMPLE` schema:

- **Input:** each vector chooses `TLS` or `DTLS`, may provide SSL key-log-style secrets, and supplies an ordered list of records with a peer direction and hexadecimal bytes.
- **Processing:** the consumer creates a new `tls_session` for each vector and feeds the listed records through `dump_record`.
- **Checks:** malformed `protocol` or `dir` values cause an assertion; fatal alerts normally cause a failed testcase, with an explicit exception for `certificate_unknown`. Empty or undecodable record bytes are skipped by the current implementation.

The group also includes tests that do not use YAML, such as constructed handshake flows, explicit secret/transcript-hash comparisons, RFC 8448 traces, TLS 1.3 PSK/ticket/early-data paths, and DTLS fragmentation-oriented construction.

PCAP files and their associated Markdown client/server logs are supporting experiment inventories, not separate CTest targets. The child READMEs are intentionally maintained as inventories of these artifacts. QUIC tests are separate under `test/testcase/quic/`.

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
2. In the normal test mode, it runs resource validation; TLS 1.3, TLS 1.2, and DTLS walkthroughs; selected RFC 8448 examples; pre-master-secret processing; TLS 1.2 AEAD and ML-KEM encoding; the `testcase_gpt()` group (including PSK, ticket, binder, HRR and early-data cases); YAML record replay; HelloRetryRequest and alert cases; and TLS/DTLS record-construction tests.

The `testcase_gpt()` dispatcher runs its groups in increasing integration complexity:

1. **Handshake negotiation and certificate policy:** `testcase_gpt_negotiation.cpp`, `testcase_gpt_certificate.cpp`.
2. **Record-state foundations:** `testcase_gpt_ccs.cpp`, `testcase_gpt_record_sequence.cpp`, `testcase_gpt_handshake_protection.cpp`, `testcase_gpt_record.cpp`, `testcase_gpt_finished.cpp`.
3. **Ticket and PSK foundations:** `testcase_gpt_session_ticket.cpp`, `testcase_gpt_psk_ticket_age.cpp`, `testcase_gpt_psk.cpp`, `testcase_gpt_psk_binder.cpp`.
4. **HRR and PSK-offer integration:** `testcase_gpt_helloretryrequest.cpp`, `testcase_gpt_psk_hrr_suite.cpp`, `testcase_gpt_psk_hrr_binder.cpp`, `testcase_gpt_psk_offer.cpp`.
5. **Early-data and renegotiation flows:** `testcase_gpt_early_data.cpp`, `testcase_gpt_early_data_buffer.cpp`, `testcase_gpt_renegotiation.cpp`.
6. **Transport integration:** `testcase_gpt_secure_prosumer.cpp`, then live `testcase_gpt_loopback_tcp.cpp`.

The `negotiation` and `record` dispatchers explicitly order basic vector/record invariants before more integrated cases. Other groups keep related protocol subcases together. Parameterized malformed-vector helpers in `common`, `negotiation`, and `certificate` create fresh sessions for each variant; the CBC timing diagnostics are separate test functions. Test scenarios must initialize their own sessions and fixtures; a preceding case's negotiated state or result must not be a precondition for a later case.

### GPT testcase source ownership

| Source | Testcase responsibility |
|---|---|
| `testcase_gpt.cpp` | Declare and dispatch the GPT testcase groups in the documented order |
| `testcase_gpt_common.cpp/.hpp` | Shared wire parsing/mutation helpers, session fixtures, and test support; no standalone testcase group |
| `testcase_gpt_negotiation.cpp` | ClientHello/ServerHello vector framing, version/cipher/compression offer selection, and composer/session-status behavior |
| `testcase_gpt_certificate.cpp` | Signature-scheme policy, CertificateRequest/CertificateVerify, and PHA Certificate state/composition |
| `testcase_gpt_ccs.cpp` | TLS 1.2 ChangeCipherSpec transitions and TLS 1.3 compatibility CCS windows |
| `testcase_gpt_record_sequence.cpp` | TLS 1.2 directional record-sequence exhaustion and reserve behavior |
| `testcase_gpt_handshake_protection.cpp` | TLS 1.3 handshake plaintext/protected-record phase transition |
| `testcase_gpt_record.cpp` | TLS/DTLS record framing, protection limits, fragmentation, interleaving, and send-failure propagation |
| `testcase_gpt_finished.cpp` | Finished verification, traffic epochs, record sequence transitions, and PHA completion |
| `testcase_gpt_session_ticket.cpp` | TLS 1.2 SessionTicket/RFC 5077 and TLS 1.3 NewSessionTicket lifecycle |
| `testcase_gpt_psk_ticket_age.cpp` | TLS 1.3 PSK ticket-age and lifetime eligibility |
| `testcase_gpt_psk.cpp` | TLS 1.3 PSK selection, modes, ticket-PSK derivation, and PSK key schedule |
| `testcase_gpt_psk_binder.cpp` | TLS 1.3 PSK binder encoding, known-answer vectors, and basic round trip |
| `testcase_gpt_helloretryrequest.cpp` | HRR key_share and selected-group validation/flow |
| `testcase_gpt_psk_hrr_suite.cpp` | HRR cipher-suite hash selection and PSK ticket compatibility |
| `testcase_gpt_psk_hrr_binder.cpp` | ClientHello1-HRR-ClientHello2 binder transcript and PSK identity continuity |
| `testcase_gpt_psk_offer.cpp` | Multi-ticket PSK offers, selected_identity, SNI binding, and PSK-mode selection |
| `testcase_gpt_early_data.cpp` | TLS 1.3 0-RTT offer/acceptance policy and EndOfEarlyData |
| `testcase_gpt_early_data_buffer.cpp` | Buffered, fragmented, rejected, and HRR-carried in-flight early-data records |
| `testcase_gpt_renegotiation.cpp` | TLS 1.2 RFC 5746 renegotiation policy, state, and composer behavior |
| `testcase_gpt_secure_prosumer.cpp` | Secure-prosumer fatal-alert, application queue, and transport-disconnect lifecycle |
| `testcase_gpt_loopback_tcp.cpp` | Live loopback TCP integration for TLS 1.2 renegotiation and TLS 1.3 PHA/session flows |

A testcase belongs in the source that owns its protocol responsibility. Shared helpers stay in `common`; scenario tests are registered by their owning group. The ServerHello unoffered-version parser scenario is therefore kept in `negotiation`, not in `common`.

3. The TLS directory's `CMakeLists.txt` collects top-level `.cpp` files into the `tls` testcase target and copies top-level `.yml` files into the build tree's TLS testcase directory.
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

The `sample.cpp` entry point invokes `testcase_gpt()`, which dispatches `testcase_gpt_psk()`, `testcase_gpt_psk_offer()`, and `testcase_gpt_early_data()` in addition to negotiation, certificate, record, session-ticket, and Finished groups.

- `testcase_gpt_psk.cpp` covers server/client ticket PSK derivation, per-ticket binder hashes, fresh-connection binder validation, RFC 8448 binder vectors, HRR transcript binders, ClientHello2 binder round trips, incompatible PSK hashes after HRR, and rejection of unoffered PSK modes.
- `testcase_gpt_psk_offer.cpp` covers ticket-age/lifetime eligibility, expired-ticket full-handshake fallback, selected_identity encoding and range, multiple-ticket offers, PSK-KE ServerHello, key-exchange-mode requirements, and SNI binding.
- `testcase_gpt_early_data.cpp` covers EndOfEarlyData prerequisites, identity-zero selection, ticket permission, ALPN/version/cipher compatibility, early-data offer/accept/reject behavior, bounded client early data, rejected-record discard, pending in-flight records until EncryptedExtensions, and buffered-record handling across HRR.
- The early-data test also checks `secure_prosumer`'s default 1 MiB pending-ciphertext limit, a configured byte limit, the fixed 64-record hard ceiling, configured-limit overflow, hard-ceiling overflow, session reset, and release of buffered plaintext only after the EncryptedExtensions decision.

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

- The [Developer Notes - TLS study checklist and historical TODOs](test.md) records study history and TODOs; a checked item is not a current automated assertion or execution result.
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
- [Developer Notes - TLS study checklist and historical TODOs](test.md) — historical study progress and TODOs, including items that need current verification.
- [Developer Notes - TLS handshake construction and observation notes](test-construct-tls-routine.md) — reference message sequences and historical OpenSSL experiment commands.
- [Developer Notes - TLS 1.3 handshake-flow sketch](tls13-flow.md) — compact 1-RTT and 0-RTT message-order orientation.

The version-specific subdirectory inventories remain under their own `Developer Notes - ...` READMEs and are linked in [How §2.6](#26-recorded-experiment-inventories).
