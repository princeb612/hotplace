# hotplace — Repository Evidence Audit

## Purpose

This document connects the project review to actual repository evidence.

## Review Attribution

Prepared with the assistance of ChatGPT (GPT-6) as an external reviewer of the hotplace project.

Review date: 2026-11-18

Source base : Revision 1132

**Recommendation → Existing Evidence → Current Status → Missing Evidence →
Possible Direction**

The purpose is to avoid recommending work that already exists.

## 1. Current Verification Model

Known project structure:

- CMake / CTest is the primary testcase execution mechanism.
- MinGW64 / GCC: CTest, with Application Verifier as an additional check.
- Ubuntu 20: CTest with Sanitizer.
- CentOS 7 / GCC 4.8.5: CTest; `test/testcase/test.sh` provides an additional Valgrind path.
- Rocky Linux 8: CTest; `test/testcase/test.sh` provides an additional Valgrind path.
- Windows / MSVC: CTest, with Application Verifier as an additional check.
- The Valgrind script selects `memcheck`, `helgrind`, and `drd`.
- FC4 x64 in a VM is retained as a historical environment previously identified for the project, but it is not independently evidenced by the current public source tree.

Therefore the review should not describe hotplace as simply "lacking
testing".

## 2. Audit Axes

### Verification

**Classification: Already Strong**

The project has project-level testcase/build infrastructure and extensive
protocol-oriented implementation records.

### Conformance

**Classification: Substantial Existing Evidence; not blanket conformance certification**

The root `README.md` maps RFC-oriented implementation/application areas.
Additional source evidence is distributed across `docs/pcapng/README.md`,
`docs/cose_jose/README.md`, `sdk/net/tls/README.md`, and the crypto/TLS
testcase documentation. These establish substantial vector and protocol
verification activity, not complete conformance for every listed RFC.

### Wire / Packet Evidence

**Classification: Substantial Existing Evidence, scenario-specific**

PCAP-oriented protocol testing and capture replay are part of the existing
verification approach. The evidence is scenario-specific; the remaining
task is to inventory which protocol, direction, version, and implementation
pairs each capture actually verifies.

### Interoperability

**Classification: Needs Structure / Visibility**

A distinct public `interop` infrastructure was not identified. This does
not prove that external interoperability work is absent. Existing protocol,
PCAP, and external-library tests should be classified as independent
evidence where appropriate.

### Robustness / Fuzzing

**Classification: Potential Capability Gap**

No clearly separate public fuzz-target, corpus, or fuzzing workflow was
identified.

This is particularly relevant to parser/decoder-heavy areas such as ASN.1,
CBOR, TLS handshake, QUIC packet/frame, HTTP/2, and QPACK.

### Performance

**Classification: Potential Capability Gap, lower priority**

No clearly separate benchmark/regression layer was identified.

The objective should be repeatable observation rather than turning hotplace
into a performance-optimization project.

## 3. Evidence Principle

Do not turn every missing artifact into a requirement.

A capability may be:

- implemented and well verified
- implemented but poorly documented
- internally tested but lacking independent validation
- experimental by design
- genuinely missing

The audit exists to tell these cases apart.

## 4. Final Audit Position

Do not write:

> hotplace needs more testing.

Prefer:

> hotplace already has substantial testing and protocol-oriented
> verification; the next opportunity is to make verification evidence more
> explicit, identify independent interoperability evidence, and selectively
> add robustness and measurement capabilities where they naturally fit.

## 5. Scope Limitation

This audit uses the publicly visible GitHub repository at Source base : Revision 1132 (reviewed 2026-11-18). It does not prove the absence of
unpublished, local, or working-tree experiments. The platform matrix is
cross-checked against `test/README.md`, `test/testcase/README.md`, and
`test/testcase/test.sh`; the FC4 x64 VM note remains historical rather than
independently reproducible repository evidence.


## 6. Revision 1149 Evidence Update

The original audit above describes the public repository snapshot at
Revision 1132. The following update records source evidence found in the
Revision 1149 working tree without transferring private test-run results
into this review.

### Current source evidence

- The TLS testcase tree is organized into focused areas for certificate,
  common handshake support, handshake, key schedule, negotiation,
  post-handshake, record, renegotiation, and transport behavior.
- Source examples cover TLS 1.2 renegotiation, TLS 1.3 KeyUpdate and
  post-handshake authentication, PQC/hybrid negotiation, PSK resumption and
  imported-PSK processing, DTLS record ordering, and secret/cache lifecycle.
- The top-level test build still separates automated testcases, applets, and
  resource-generation tools.
- The Trial/OpenSSL review records the adapter boundary and retained
  peer/capture scenarios; it does not infer feature parity or fresh
  interoperability from source presence.
- The QUIC capture example processes QUIC packet and stream state for an
  HTTP/3 capture. It does not invoke the HTTP/3 frame parser or QPACK decoder.
- The HTTP server builder can configure a Trial QUIC listener and `h3`
  ALPN, but the common HTTP server consumer dispatches HTTP/1.1 and HTTP/2
  only.

The COSE source has a Partial IV encryption path that pads the Partial IV and combines it with the context IV using OR, while the corresponding MAC combination code is commented out. The RFC 8152 C.4.2 Partial IV vector is present in the testcase tree. This source/vector pairing should be read as an implementation plus an independent review question, not as proof that the RFC XOR operation is satisfied.

### Updated classification

| Evidence area | Revision 1149 view |
|---|---|
| Component tests | Broad and more explicitly organized for TLS state transitions; source presence is not a test-run claim |
| RFC / protocol vectors | Substantial, protocol- and scenario-specific |
| Packet / capture | TLS/DTLS and QUIC replay paths exist; HTTP/3 replay stops at QUIC packet/stream interpretation |
| Interoperability | Real peer scenarios exist, but a complete direction × adapter × version × peer matrix is not established |
| Fuzzing | No dedicated fuzz target/corpus/workflow identified in the reviewed test/build structure |
| Performance | No distinct benchmark/regression target identified in the reviewed test/build structure |

The evidence principle remains unchanged: classify the layer actually
exercised. A source testcase, QUIC packet replay, or configured listener
must not be promoted into a broader claim about end-to-end protocol
integration or interoperability.
