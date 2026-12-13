# hotplace — Project Review

## Review Attribution

This review was prepared with the assistance of ChatGPT (GPT-6)
as an external reviewer of the hotplace project.

The observations and future-direction proposals in this document are
review findings, not project commitments. The project owner retains
final responsibility for deciding which recommendations to adopt.

Review date: 2026-11-18

Source base : Revision 1132

## 1. Project Identity

hotplace is a personal C++ project for studying, implementing, testing,
and connecting low-level technologies encountered in systems, networking,
cryptography, data representation, and protocol engineering.

The project is therefore not intended to compete directly with a
specialized library such as a dedicated QUIC implementation, TLS library,
or ASN.1 compiler.

Its primary purpose is different:

> **Understand difficult systems technologies by implementing them,
> connecting them, testing them, and preserving the resulting knowledge
> in source code and documentation.**

Some characteristics that may appear unusual from a conventional
production-library perspective are deliberate project boundaries.

## 2. Strengths

### 2.1 Breadth with Internal Connections

hotplace covers a wide range of related technologies and studies their
relationships rather than treating them as isolated topics.

Examples include HTTP/2 and HPACK, QUIC and HTTP/3, TLS and handshake
extensions, ASN.1, type systems, constraints, encoding, parsing, runtime
objects, cryptographic and certificate-related components, and packet,
frame, stream, parser, and data-representation infrastructure.

### 2.2 Implementation-Oriented Learning

Difficult subjects are approached through implementation, experiments,
test cases, debugging, and source-level investigation.

The source tree itself is part of the learning record.

### 2.3 Low-Level Ownership

The project contains low-level implementations and utilities instead of
depending on a large collection of external libraries. This provides
direct visibility into binary representation, parsing, encoding/decoding,
protocol state, packet/frame processing, cryptographic integration, and
resource handling.

### 2.4 Long-Term Experimental Continuity

The project has accumulated knowledge over a long period. Source, tests,
documentation, and revision history provide continuity for revisiting
earlier subjects.

### 2.5 Cross-Domain Experimentation

The project connects subjects usually studied separately, which is useful
for understanding how protocol stacks depend on parsing, serialization,
cryptography, transport, and application layers together.

## 3. Limitations

### 3.1 Large Scope

Breadth naturally makes complete maturity difficult. Some components are
substantially developed while others remain experimental.

### 3.2 Uneven Maturity

Components differ in test coverage, interoperability evidence,
documentation, API stability, performance measurement, and maintenance.

### 3.3 Single-Developer Maintenance

The project depends heavily on the project owner's knowledge and continuity,
which naturally limits parallel development and review capacity.

### 3.4 Modern Ecosystem Compatibility

Maintaining C++11 source compatibility remains a project constraint, but
the current CMake defaults are toolchain/platform-specific: GNU on UNIX
uses C++11, while GNU on Windows and MSVC select C++14; `SET_STDCPP` can
override the configured value. The compatibility target can still limit
the use of newer language features when portability across supported
toolchains is required.

### 3.5 External Validation

Internal tests provide important evidence, while interoperability and
independent validation provide a different kind of evidence.

## 4. Intentional Trade-offs

These should not automatically be treated as problems to fix.

- **C++11 source compatibility as a target, with toolchain-specific C++14 configurations**
- **Minimal external dependencies**
- **Breadth over specialization**
- **Experimentation over productization**

Not every experiment needs to become a production-quality standalone
library.

## 5. Comparative Perspective

Specialized projects are useful references for engineering practices,
not competitors or templates that hotplace must reproduce.

Relevant comparison areas include QUIC transport, HTTP/2/HPACK,
HTTP/3/QPACK, TLS/crypto, ASN.1, testing, fuzzing, performance, API
stability, and documentation.

The purpose of comparison is to identify useful capabilities and engineering
patterns, not to rank projects.

## 6. Capability Gaps

A useful verification ladder is:

**Build Verification → Component Test → Protocol / Format Test Vector →
Wire / Packet Verification → Interoperability → Fuzz / Robustness**

Each level answers a different question. A component does not necessarily
need every level, but its available evidence should be understandable.

Potential gaps to examine include interoperability evidence, systematic
fuzzing/robustness, lightweight performance measurement, and clearer
component maturity boundaries.

## 7. Future Direction

### 7.1 Defend

Preserve C++11 compatibility, older-environment awareness, limited external
dependencies, implementation-oriented learning, low-level protocol study,
cross-domain experimentation, source as technical record, and documentation
connected to implementation history.

### 7.2 Strengthen

Strengthen testcase organization, protocol vectors, interoperability
evidence, parser/decoder robustness, documentation, reproducibility,
platform verification, API boundaries, regression testing, fuzzing, and
performance measurement where appropriate.

The goal is not to add all of these everywhere. The goal is to make
existing capabilities easier to verify and understand.

### 7.3 Explore

Natural exploration areas include broader HTTP/3 interoperability, deeper
QUIC recovery/congestion-control study, ASN.1 generation, post-quantum
cryptography, certificate/PKI processing, protocol conformance tooling,
packet diagnostics, additional compression formats, systematic fuzzing,
and repeatable benchmarks.

These are candidates, not commitments.

## 8. What Should Not Become a Goal

hotplace does not need to become a replacement for mature security
libraries, a complete production-grade QUIC stack, a project maximizing
modern C++, or a project maximizing supported protocols.

Experimental components should remain allowed.

## 9. Guiding Principles

- Understand Before Abstracting
- Implementation Is Part of Documentation
- Compatibility Is a Design Constraint
- Breadth Must Have Connections
- Tests Define Confidence
- Specialized Projects Are References, Not Competitors
- Preserve Freedom to Experiment
- Add Complexity Deliberately

## 10. Long-Term Direction

**Personal Research → Direct Implementation → Cross-Domain Connection →
Test / Verify / Interoperate → Document the Knowledge → Preserve and Refine the Work**

The goal is not to optimize hotplace into a different project.

> **Do not optimize hotplace into a different project.**
>
> **Strengthen what it already is, and selectively expand what naturally
> follows from it.**

## 11. Repository Evidence Review

The public repository provides an important correction to a simple
"testing gap" interpretation.

The public source tree documents a broad range of implementation and
application areas. The evidence is distributed across the root
`README.md`, protocol-specific study material, packet/capture notes, and
component testcase documentation. Examples include `docs/pcapng/README.md`,
`docs/cose_jose/README.md`, `sdk/net/tls/README.md`, and
`test/testcase/crypto/advisor/README.md`. These sources show substantial
RFC/vector-oriented and wire/packet verification activity, but they do not
constitute a blanket conformance certification for every listed protocol.

Therefore hotplace should **not** be described as lacking testing in
general, while the available evidence should still be scoped carefully.

Current classification:

- **Substantial Existing Evidence:** build/test infrastructure, component
  tests, RFC/vector-oriented verification, and packet/capture-oriented work.
- **Needs Structure / Visibility:** a repeatable inventory of independent
  interoperability evidence and the exact configurations/scenarios covered.
- **Potential Capability Gap:** dedicated fuzzing/robustness infrastructure
  and a repeatable benchmark layer.

The Revision 1132 public-repository review did not identify a distinct
fuzz-target, fuzz-corpus, or fuzzing workflow, nor a separate benchmark/
regression layer. Some component tests contain large workloads or
speed-oriented paths, but those are not equivalent to a dedicated benchmark
framework. This is evidence about the visible public repository structure,
not proof that no local or experimental work exists.

The next step is therefore not to "add testing" in general, but to make
existing verification evidence more explicit and selectively add
independent robustness evidence.


## 12. Revision 1149 Update

This addendum records changes observed in the current source after
the original Revision 1132 review. The earlier project assessment remains
the historical baseline; this update does not turn review proposals into
project commitments.

### Current implementation shape

The TLS area has expanded beyond the earlier PSK/0-RTT work. The current
source includes TLS 1.2 renegotiation handling, TLS 1.3 KeyUpdate and
post-handshake authentication, PQC/hybrid key-share negotiation,
RFC 9258 imported-PSK processing for TLS 1.3 and DTLS 1.3, version and
handshake-order guards, DTLS record reordering, and more explicit
credential/cache/temporary-secret lifecycle handling. These mechanisms
belong to different protocol state transitions and should remain distinct
in both implementation and documentation.

The Net layer continues to use a shared socket/server abstraction with
OpenSSL and Trial as selectable sibling adapters. The adapter choice is
below the common server/session orchestration; Trial is not the whole Net
implementation.

The HTTP server reuses that common server/session path for HTTP/1.1 and
HTTP/2. The builder can configure a QUIC listener and `h3` ALPN through
the Trial adapter, but the HTTP server's request consumer does not yet
dispatch HTTP/3 frames/QPACK into application requests. This is a useful
example of why a configured endpoint, a protocol component, and an
end-to-end application path are different architectural claims.

### Current evidence and restraint

The COSE security-object path also needs a focused source correction/review: the Partial IV encryption path currently uses OR instead of the RFC-described XOR, and the corresponding MAC combination block is commented out. The RFC 8152 C.4.2 vector exists, but its presence alone does not establish correct Partial IV nonce construction.


The TLS testcase tree now has more focused organization around handshake,
key schedule, negotiation, post-handshake, record, renegotiation, and
transport concerns. The project still has distinct testcase, applet, and
tool areas. These provide substantial implementation-oriented learning
material, but the presence of test sources is not a blanket conformance
claim or evidence that a particular build/test run occurred during this
review.

The current reviewed test/build structure does not expose a dedicated
fuzz-target/corpus/workflow or a distinct benchmark/regression target.
Interoperability evidence remains scenario-specific and should be described
by its actual peer, adapter, protocol version, direction, and capture scope.

The project's defining purpose remains implementation-oriented learning and
cross-domain connection. The latest changes strengthen that identity; they
do not imply that every protocol family has a complete production-grade
integration or that every possible verification layer must be added.
