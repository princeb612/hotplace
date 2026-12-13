# hotplace — Capability Gap Assessment

## Review Attribution

Prepared with the assistance of ChatGPT (GPT-6) as an external reviewer
of the hotplace project.

Review date: 2026-11-18

Source base : Revision 1132

This document is an assessment framework, not a mandatory roadmap.

## 1. Verification Evidence

A useful verification ladder is:

**Build Verification → Component Test → Protocol / Format Test Vector →
Wire / Packet Verification → Interoperability → Fuzz / Robustness**

These layers answer different questions. Not every component needs every
layer; the important point is to make the available evidence explicit.

## 2. Interoperability

Potential targets include TLS with established TLS implementations,
HTTP/2 with an independent HTTP/2 implementation, QUIC/HTTP/3 with
established implementations, and ASN.1 with independent ASN.1 tooling.

The objective is not to replace internal tests but to add an independent
source of confidence.

At present, interoperability should be treated as **Needs Structure /
Visibility**, not as a confirmed missing capability.

## 3. Fuzzing

Fuzzing is particularly relevant to ASN.1, CBOR, TLS handshake, QUIC
packet/frame, HTTP/2, and HTTP/3/QPACK parsing and decoding.

A useful first step is to identify high-risk input boundaries and create
small, reproducible fuzz targets with seed inputs and regression cases.

The Revision 1132 public source review did not identify a dedicated
fuzz-target, fuzz-corpus, or fuzzing workflow. This is a statement about
the visible public repository structure, not proof that no local or
experimental fuzzing exists. Fuzzing remains the clearest candidate for a
new, independently repeatable verification capability.

## 4. Performance Measurement

Performance remains secondary to correctness and understanding.

Useful measurements could include encoding/decoding throughput, parser
throughput, packet processing, cryptographic operation cost, and memory
behavior.

The objective should initially be observation and regression detection,
not aggressive optimization.

No clearly separate benchmark/regression target or measurement workflow
was identified in the Revision 1132 public source. Some component tests
contain large workloads or speed-oriented paths, but those do not by
themselves form a repeatable benchmark/regression layer. This remains a
lower-priority capability candidate.

## 5. API and Component Maturity

A useful conceptual maturity model is:

**Experimental → Stable Internal Component → Documented Component → Public API**

Not every component needs to become a public API.

## 6. What Comparable Projects Teach

Specialized projects commonly separate unit tests, integration tests,
interoperability, fuzz targets, fuzz corpora, protocol vectors, security
processes, release discipline, and component boundaries.

These are references for practices that may strengthen hotplace, not
requirements to reproduce another project's structure.

## 7. Revised Priority

1. **Make the existing verification model explicit**
2. **Identify and document existing interoperability evidence**
3. **Consider targeted fuzzing for parser/decoder boundaries**
4. **Consider lightweight benchmarks where measurements add useful knowledge**

This is not a ranking of project features. It is a practical investigation
order.

## 8. Decision Rule

Before adding a capability, ask:

1. Does it strengthen an existing hotplace capability?
2. Does it provide useful evidence of correctness or robustness?
3. Does it preserve compatibility and dependency boundaries?
4. Does it create reusable technical knowledge?

If mostly no, it does not automatically belong on the roadmap.

## 9. Repository Evidence Review

The public source tree contains substantial verification material: the root
`README.md` maps implementation/application areas; protocol and study
documents point to test vectors and packet/capture replay; and the testcase
tree includes crypto, TLS/DTLS, ASN.1, parser, and other component tests.
Examples include `docs/pcapng/README.md`, `docs/cose_jose/README.md`,
`sdk/net/tls/README.md`, and `test/testcase/crypto/advisor/README.md`.
These are evidence of existing verification activity, not proof of
complete RFC conformance or independent interoperability across every
protocol and implementation.

Therefore:

- **Conformance evidence:** Substantial, but not a blanket conformance certification
- **Component Testing:** Broad source-level coverage is present
- **Wire / Packet Evidence:** Packet captures and protocol-vector evidence exist; coverage remains protocol- and scenario-specific
- **Interoperability:** Existing evidence should be inventoried and made repeatable; a comprehensive cross-implementation matrix is not clearly exposed
- **Fuzzing:** Potential Capability Gap; no dedicated public fuzz-target/corpus/workflow identified
- **Benchmarking:** Potential Capability Gap, lower priority; no distinct benchmark/regression layer identified

The distinction is important: hotplace already has substantial testing and
verification activity. The opportunity is to make its evidence model more
explicit, distinguish source tests from executed tests, and add independent
robustness capabilities selectively.


## Revision 1149 Addendum — Current Evidence Boundary

This addendum updates the evidence assessment against the private
`working` source at Revision 1149. The original assessment above remains a
Revision 1132 snapshot.

The TLS source and testcase tree now expose a broader set of focused
protocol-state examples: TLS 1.2 renegotiation, TLS 1.3 KeyUpdate and
post-handshake authentication, PQC/hybrid group negotiation, imported PSK
processing for TLS 1.3 and DTLS 1.3, version/message-order guards, DTLS
reordering, and PSK/cache/temporary-secret lifecycle handling. The GPT TLS
testcase area is grouped by certificate, common, handshake, key schedule,
negotiation, post-handshake, record, renegotiation, and transport concerns.
These are source-level examples and test responsibilities; this addendum
does not claim that a test suite was run during this review.

The current test build structure still separates `testcase`, `applet`,
and `tool`. The reviewed top-level test configuration does not expose a
dedicated fuzz-target/corpus/workflow or a distinct benchmark/regression
target. This remains a potential capability gap, not a statement that no
local experiment exists.

Interoperability evidence remains scenario-specific. The Trial/OpenSSL
adapter comparison, external-PSK examples, applets, and packet captures
provide useful independent-peer or wire-observation paths, but they do not
form a comprehensive matrix across all protocol versions, directions,
adapters, and peers.

The COSE security-object path also retains a concrete source-level gap: the Partial IV encryption path uses bitwise OR where RFC 8152 §3.1 describes XOR, and the corresponding MAC combination block is commented out. An RFC C.4.2 Partial IV vector is present, but source presence is not evidence that the nonce construction is correct.

The HTTP/3 boundary remains important when classifying evidence: HTTP/3 frame
and QPACK components exist, and the HTTP/3 capture example follows QUIC
packet/stream processing, but that replay does not decode HTTP/3 frames or
QPACK and the common HTTP server does not dispatch HTTP/3 requests. A QUIC
capture containing HTTP/3 traffic is not itself HTTP/3 application-level
verification.
