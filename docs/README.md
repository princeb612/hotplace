# hotplace study

**Edition 1 · Revision 1146**

> Source base : Revision 1146

> A compact study map of the hotplace project.
> The documents record concepts, relationships, development traces,
> and verification work; the source remains the authority for the
> current implementation.

## Document Guide

- [Document Guide](guide/document-guide.md)

The document structure and writing rules are defined once in the guide.
Topic documents use that structure without repeating the guide.

## How to Read This Study

The map is organized around the questions a reader is likely to ask, not around
the source-tree directory structure. A first reading can follow this path:

```text
project foundation
      ↓
execution / verification support
      ↓
structured I/O
      ↓
syntax / representation
      ↓
semantic models
      ↓
protocol and security state
      ↓
transport / server execution
      ↓
observation and verification
```

The execution/verification line is part of the common foundation rather than a
separate application subsystem:

```text
base
 │
 ├── common representation / runtime
 │
 └── execution / verification support
       │
       ├── cmdline      → execution conditions
       ├── testcase     → concrete test execution
       ├── test_case    → assertion / result
       └── logger       → observation / presentation
```

The detailed error/result semantics remain in the Error Model document. The
root map only records the architectural relationship so that a reader does not
mistake these facilities for protocol-specific test code. Base-level process
execution support belongs to the execution/platform foundation; it is not a
protocol-specific subsystem.

This is a reading path, not a build dependency graph. The useful question at
each step is **why the next boundary became necessary**. The topic documents
then provide the detailed history, structure, flow, and verification for that
boundary. For a first reading, it is often clearer to choose one of these
paths rather than read every topic in order:

```text
structured-data path
Base → IO → Parser / Payload → ASN.1

security path
Base → Crypto → TLS → QUIC → HTTP/3
Base → Crypto → COSE / JOSE

network path
Base → IO → Network Server → HTTP/2 / HTTP Server

verification path
any topic → interoperability / vectors → PCAPNG / replay
```

Each path is a learning route, not a claim about source dependency or
development chronology.

The documents are grouped by the question they primarily own. The grouping
is not a dependency hierarchy: a topic may use another layer without owning
its concepts.

### Foundation

- [Build](build/README.md)
- [Error Model](error/README.md)
- [Testcase Infrastructure](testcase/README.md)
- [SDK Base](base/README.md)
- [SDK I/O](io/README.md)
- [Parser](io/parser/README.md)
- [Payload](io/payload/README.md)

`base` describes the reusable foundation for representation, algorithms,
portability, runtime support, and verification. `io` describes the transition
from generic representation to structured input/output, including payload,
parser, CBOR, and ASN.1. `error` describes the common error/result model.
`payload` describes the generic binary field-layout and reader/writer
substrate used by higher-level protocol and security structures.

- Revision 1114 remains the shared-build verification baseline for the tested
  MinGW64, MSVC, Ubuntu 20, Rocky Linux 8, and CentOS 7 configurations.
- Revision 1116 separates project version values into `version.txt`, included by the root
  `CMakeLists.txt`, and uses them for consistent file-version metadata in
  MinGW64/MSVC-generated binaries.
- Revisions 1118–1119 strengthen ASN.1 runtime value validation, including built-in type checks and ENUMERATED constraint
  handling.
- Revisions 1120/1122 add parameterized type specialization and
  instantiation work, and Revision 1123 advances loader/publisher reconstruction
  of parameterized definitions and formal parameter lists.
- Revision 1124 adds state propagation to parse-tree traversal and uses that state to collect actual
  type/value parameters for publisher-side specialization. The parameterized
  test checks the reconstructed module representation for a concrete
  instantiation; this is a verified integration step, not complete coverage of
  every parameterized ASN.1 form.
- Revision 1125 adds move-aware parameterized specialization overloads and
  extends the OID utility path with named ASN.1 arc extraction and
  dictionary-backed reconstruction of ASN.1-braced notation. The same revision
  adds `t_trie::trace()` for sequences whose every prefix is a registered
  terminal key, and corrects AVL copy-assignment size propagation.

These are topic-level implementation changes; they do not alter the study map's layer relationships.

### Cryptographic and Security Semantics

- [Cryptography](crypto/README.md)
- [TLS](tls/README.md)
- [COSE / JOSE](cose_jose/README.md)
- [Parser / ASN.1 Semantic Construction](asn.1/README.md)

`crypto` owns cryptographic keys and operations. TLS, JOSE, and COSE use that
substrate but own their own protocol/security-object semantics. Parser owns
generic syntax processing; ASN.1 owns ASN.1 notation, semantic construction,
and runtime schema/object meaning.

Revision 1132 established a more precise TLS 1.3 resumption and early-data
path: PSK binders use the hash associated with each offered identity, PSK
selection is checked against the offered identities and key-exchange modes,
and 0-RTT acceptance is constrained by the selected ticket and negotiated
connection parameters. Pending and rejected early-data ciphertext also have
independent byte and record-count bounds.

A source comparison across Revisions 1133–1145 shows that the TLS work then
expanded beyond resumption:

- TLS 1.3 **KeyUpdate** advances application traffic keys independently by
  direction, with request/response coordination and generation limits.
- TLS 1.3 **post-handshake authentication** adds a request-context-correlated
  CertificateRequest and client authentication/decline response path.
- TLS 1.2 **renegotiation** gains explicit peer-request handling and
  record-sequence reserve behavior; it is not the TLS 1.3 KeyUpdate mechanism.
- **PQC and hybrid key-share negotiation** distinguish the peer's
  supported-groups offer from the key shares actually sent, apply local
  capability and policy filtering, prefer eligible PQC groups, and preserve
  retry-group continuity through HelloRetryRequest.
- Session and record protection work adds clearer lifecycle boundaries for
  resumption tickets, Finished/CCS transitions, key-usage limits, and
  directional protection state.

Revision 1146 fixes a callback-session lifetime in an external-PSK loopback
regression; it does not add a new TLS protocol feature. The companion TLS
study and architecture reviews describe the implementation paths and
registered source-level regression groups. This documentation audit inspected
the relevant sources but did not execute the test suite.

### Network and Protocol Processing

- [Network Server](network_server/README.md)
- [HTTP Server](http_server/README.md)
- [HTTP/2](http2/README.md)
- [HPACK](hpack/README.md)
- [HTTP/3](http3/README.md)
- [QUIC](quic/README.md)

These documents describe different boundaries that meet around transport I/O.
They should not be read as one strictly increasing protocol stack:
`network_server` owns session, scheduling, stream accumulation, protocol
detection, framing consumption, and dispatch, while individual protocol
documents own their protocol semantics.

### Observation and Reproduction

- [PCAPNG / Capture-Replay](pcapng/README.md)

PCAPNG is treated as an observation and verification boundary rather than as
a protocol layer. Captures connect live interoperability work with
reproducible protocol test vectors.

## Relationship

The overall relationship is easier to understand as several interacting
dimensions rather than as one strict stack. The following map is a reading aid:

```text
                         semantic meaning
        ┌────────────────────┼─────────────────────┐
        │                    │                     │
      ASN.1              COSE / JOSE          HTTP semantics
        │                    │                ┌────┴────┐
        │                    │              HTTP/2    HTTP/3
        │                    │                │         │
        │                    │              HPACK       │
        │                    │                │         │
        └──────────────┬─────┴────────────────┴─────────┘
                       │
                 representation /
                 cryptographic mechanisms
                       │
              ┌────────┴────────┐
              │                 │
           payload            crypto
                                │
                       ┌────────┴────────┐
                       │                 │
                      TLS              QUIC
                       │                 │
                       └────────┬────────┘
                                │
                         network_server
                                │
                         TCP / UDP / I/O
                                │
                          PCAPNG / replay
```

The diagram is intentionally conceptual:

- **ASN.1** now has a broader ASN.1 grammar and semantic-reconstruction path: LALR(1)/GLR parser selection, GSS-based GLR parsing, module IMPORTS/EXPORTS and reference resolution, and a working loader-to-module flow.
  - Revisions 1102–1103 add parameterized-assignment grammar work and a TypeAssignment publisher fix.
  - Revision 1104 prototypes `asn1_parameterized_type::define` and `asn1_parameter::value`, and renames the module registry to `asn1_modules` while advancing the binary parsing-table format to revision 3.
  - Revisions 1120/1122 add runtime specialization/instantiation work.
  - Revision 1123 reconstructs parameterized type definitions and formal parameter lists.
  - Revision 1124 carries instantiation state through parse-tree visitation, gathers actual type/value parameters from `SimpleTypeSpec` and `ValueElement`, and specializes the referenced parameterized type in the publisher. It also advances the `asn1.ptb` binary parsing-table revision to 4; `asn1notation.ptb` remains at revision 3. The parameterized testcase verifies the resulting module representation for `MyPacket ::= FRAME{ OCTET STRING, 1024 }`; broader notation coverage remains a separate question.
- **ASN.1** describes a language-to-semantic-object path. It is not simply
  another network layer.
- **Payload** is a reusable binary representation mechanism. It supports
  protocol/security structures but does not own their semantics.
- **Crypto** is the shared cryptographic substrate: key material, hashing,
  MAC, encryption, signature, key exchange/KEM, and related algorithm
  selection. Revision 1105 also fixes COSE Partial IV nonce construction and
  restores Authenticode revocation checking; these are consumer-level flows
  built on the shared cryptographic substrate. PQC fits here as additional
  cryptographic operations and key types.
- **TLS** owns handshake, transcript, key schedule, record protection, and
  transport integration. It consumes `crypto` rather than defining the
  underlying cryptographic algorithms.
- **COSE / JOSE** own security-object and algorithm-container semantics,
  including their use of keys, signatures, MACs, encryption, and
  Base64URL/CBOR/JSON representations.
- **QUIC** owns packets, frames, streams, packet protection, and the
  integration of TLS handshake bytes into QUIC. HTTP/3 is above QUIC.
- **HTTP/2 / HPACK** form a protocol-specific branch: HTTP/2 owns frames and
  connection/stream semantics; HPACK owns header compression.
- **network_server** owns the execution boundary around transport I/O:
  socket/multiplexer, session, event queue, stream accumulation, protocol
  detection, framing, consumption, and dispatch.
- **PCAPNG** cuts across the stack. It records actual wire behavior and can
  become a reproducible capture-replay test vector. A replay vector verifies the
  protocol path it feeds; it does not by itself prove end-to-end server
  integration.

### Layer Ownership

A useful way to read the repository is to separate **meaning**, **mechanism**,
and **execution**:

```text
meaning / protocol semantics
  │
  ├── ASN.1 notation / schema semantics
  ├── COSE / JOSE security-object semantics
  └── HTTP / TLS / QUIC protocol semantics
        │
        ├───────────────┐
        ▼               ▼
representation     cryptographic substrate
  │                     │
  └── payload           └── crypto
                           │
                           ├── TLS
                           ├── COSE / JOSE
                           └── PQC algorithms
        │                    │
        └──────────┬─────────┘
                   ▼
             transport execution
                   │
                   └── network_server
                         │
                         ├── TCP
                         ├── UDP / DTLS
                         └── QUIC
                               │
                               ▼
                       observation / verification
                               │
                               └── PCAPNG / replay
```

This is not a strict call graph. It is a **topic ownership map**: each arrow
means that a topic may consume concepts or mechanisms from another topic.
Shared substrates should not absorb the protocol semantics of their consumers.

## Important Cross-Topic Relationships

### Security stack

```text
COSE / JOSE
     │
     ├── key representation
     ├── signature / MAC
     ├── encryption
     └── algorithm identifiers
     │
     ▼
   crypto
     │
     ├── classical algorithms
     └── PQC
          ├── ML-KEM
          ├── ML-DSA
          └── related hybrid/key/signature mechanisms
```

TLS follows a different security-object model but shares the same
cryptographic substrate:

```text
TLS
 │
 ├── handshake
 ├── authentication
 ├── key schedule
 ├── record protection
 └── QUIC integration
       │
       ▼
     crypto
```

The commonality is therefore **cryptographic operation and key material**, not
that TLS, JOSE, and COSE are the same protocol.

### HTTP stack

```text
HTTP/1.x ────────────────┐
                         │
HTTP/2 ── HPACK ─────────┤
                         │
HTTP/3 ── QUIC ──────────┘
                         │
                         ▼
                    application
```

HTTP/2 and HTTP/3 share HTTP-level intent but use different transport and
framing mechanisms. HPACK belongs specifically to HTTP/2; HTTP/3 uses QUIC
and its own header-compression path.

### Transport / security boundary

```text
TCP
 │
 └── TLS ──► application protocol

UDP
 ├── DTLS ─► application protocol
 └── QUIC
       ├── packet / frame / stream
       ├── TLS handshake integration
       └── HTTP/3
```

The important boundary is that TLS and QUIC are related, but QUIC is not
merely "TLS over UDP": QUIC carries TLS handshake bytes in CRYPTO frames and
has its own packet protection and transport state.

### Observation boundary

```text
live client/server
       │
       ▼
transport + protocol processing
       │
       ▼
PCAPNG capture
       │
       ├── human/debug observation
       └── YAML / replay test vector
                    │
                    ▼
             deterministic verification
```

This makes PCAPNG a bridge between **implementation behavior** and
**reproducible study/test evidence**, rather than a lower protocol layer.

## Reading the Repository

A first-time reader does not need to follow the source tree or the development chronology. The documents are arranged so that the project can be understood by following the problems that led from one layer to the next.

A useful first pass is:

```text
1. Build / Base
      ↓
2. IO foundation
      ↓
3. representation / syntax mechanisms
      ├── Payload
      └── Parser
      ↓
4. choose a semantic path
      ├── ASN.1 → semantic construction → runtime
      ├── Crypto → TLS / COSE / JOSE
      └── Payload → network protocols
      ↓
5. Network Server
      ↓
6. HTTP/2 / QUIC / HTTP/3
      ↓
7. PCAPNG / verification
```

This is a **reading path**, not a dependency graph. It is useful because each step answers a question raised by the previous one:

- **Build / Base** — what common foundation does the project assume?
- **IO foundation** — where do reusable stream, representation, and structured-data mechanisms live?
- **Payload / Parser** — how are bytes laid out and how is language structure recognized?
- **ASN.1** — how does recognized syntax become a semantic schema and runtime object?
- **Crypto / TLS / COSE / JOSE** — how are cryptographic operations and security semantics organized?
- **Network Server** — how does arriving transport data become scheduled, accumulated, and dispatched work?
- **HTTP / QUIC** — how do concrete protocol semantics sit on top of those transport mechanisms?
- **PCAPNG** — how are real implementation behaviors observed and turned into reproducible evidence?

The reader can then branch according to interest:

```text
                 hotplace
                    │
          ┌─────────┼─────────┐
          ▼         ▼         ▼
       ASN.1     Security   Network
          │         │         │
 parser → runtime  crypto    server
                    │         │
                 TLS/JOSE   HTTP/QUIC
                              │
                           PCAPNG
```

The purpose of the documents is not to make the reader memorize class names. A topic should first explain **why the concept exists, what problem it solves, and where its boundary is**; source names are then provided as anchors for deeper inspection.

For implementation verification, read the protocol document together with its verification material rather than treating a capture or testcase as an independent topic:

```text
concept
  ↓
implementation
  ↓
interoperability / vector
  ↓
PCAPNG or replay
  ↓
observed result
```

These are complementary reading paths through the same project, not competing architectures.

## Relationship vs. History

The relationship map describes **what concepts depend on or interact with what
other concepts**. It should not be read as a development chronology.

Development history is reconstructed separately from the project's recorded
history, primarily through `CHANGELOG.md`. A later topic appearing higher in
this map does not imply that it was developed later.

## Publication

```text
┌──────────────────────────────────────┐
│ hotplace study                       │
│ Edition 1 · Revision 1146            │
│ Documented with GPT-6                │
│ — study, reconstruction & review     │
└──────────────────────────────────────┘
```

## Working Drafts

Important study context discovered during reconstruction is temporarily preserved
under [`draft/`](draft/README.md) before being compressed into the topic document
that owns it. Drafts are intentionally more exploratory than the final study
maps so that useful reasoning and diagrams are not lost between conversations.
