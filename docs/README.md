# hotplace study

**Edition 2 · Revision 1157**

> Source base : Revision 1157

Hotplace is studied by following the problems and concepts that connect its
areas—not by reading every source directory in order. This map provides the
learning routes and points to the document that owns each subject.

## Three Documentation Views

```text
                         hotplace documentation
                                  │
             ┌────────────────────┼────────────────────┐
             │                    │                    │
             ▼                    ▼                    ▼
        source-tree              /docs               /review
           docs               study flow       architecture review
             │                    │                    │
             ▼                    ▼                    ▼
       "what is here?"      "how did I learn?"   "how are things
                                                   connected?"
             │                    │                    │
             ▼                    ▼                    ▼
       module identity       concepts and        relationships,
       and source details    progression         boundaries, evolution
```

- **Source-tree documentation** explains a directory or module: its identity,
  responsibilities, public interfaces, and source organization.
- **`/docs`** explains the learning path: why a concept is needed, how it
  relates to earlier concepts, and how to understand it through examples.
- **`/review`** examines cross-cutting relationships, architectural
  boundaries, implementation evolution, and source-backed review findings.

These views complement one another. They are not three editions of the same
material.

## How to Read This Study

A useful first route is:

```text
common foundation
      ↓
structured input / output
      ↓
representation and parsing
      ↓
semantic models
      ↓
cryptographic and protocol state
      ↓
transport and server execution
      ↓
application protocols
      ↓
observation and reconstruction
```

This is a reading route, not a build dependency graph. At each step, ask what
problem the next concept solves.

### Foundation and Structured Data

- [Error Model](error/README.md)
- [Testcase Infrastructure](testcase/README.md)
- [SDK Base](base/README.md)
- [SDK I/O](io/README.md)
- [Parser](io/parser/README.md)
- [Payload](io/payload/README.md)
- [ASN.1](asn.1/README.md)
  - [ASN.1 Loader](io/asn.1/loader/README.md)
  - [ASN.1 Module and Runtime](io/asn.1/runtime/README.md)

The common foundation provides reusable runtime, representation, and error
mechanisms. I/O turns those mechanisms into structured byte processing.
Parsing recognizes language structure; ASN.1 then gives that structure
schema-level meaning and runtime representation.

### Cryptographic and Security Semantics

- [Cryptography](crypto/README.md)
- [TLS](tls/README.md)
- [COSE / JOSE](cose_jose/README.md)

Cryptography provides reusable operations and key representations. TLS owns
handshake, transcript, key-schedule, and record-protection semantics. COSE and
JOSE organize security objects and their serialization rules. They share
cryptographic mechanisms without sharing one protocol model.

### Transport and Application Protocols

- [Network Server](network_server/README.md)
- [HTTP Server](http_server/README.md)
- [HTTP/2](http2/README.md)
- [HPACK](hpack/README.md)
- [QUIC](quic/README.md)
- [HTTP/3](http3/README.md)

The network server provides the execution context around sockets, sessions,
events, and protocol dispatch. HTTP/1.1 and HTTP/2 use the server's TCP/session
path; HTTP/3 uses QUIC streams and has a distinct integration boundary.

### Observation and Further Study

- [PCAPNG](pcapng/README.md)

Captures, key logs, RFC examples, and test fixtures are useful ways to inspect
how a protocol behaves. They are study material: each example should explain
which wire or state transition it makes understandable. Execution results and
verification matrices belong in project verification records, not in this
study map.

## Learning Routes

Choose a route based on the question being studied.

```text
structured-data
Base → IO → Parser / Payload → ASN.1

security
Base → Crypto → TLS
Base → Crypto → COSE / JOSE

network and application
Base → IO → Network Server → HTTP/1.1 / HTTP/2
Crypto → TLS → QUIC → HTTP/3

observation
protocol concept → wire example → PCAPNG / replay
```

The routes are conceptual. They do not claim that every topic is a strict
runtime dependency of the next one.

## A Study Path That Took Detours

The project's study history is not a single predesigned stack. For example,
the HTTP/2 study exposed enough header-compression detail to study HPACK
separately; HTTP/3 then led to QPACK and QUIC; QUIC's use of TLS handshake
messages led to a deeper TLS study; and the work later returned to QUIC with
that handshake model understood.

```text
HTTP/2
  ↓
HPACK
  ↓
QPACK
  ↓
QUIC
  ↓
TLS handshake / extensions / key schedule
  ↓
QUIC integration
  ↓
ASN.1 grammar / semantics / runtime
```

This is a reconstruction of a learning path, not a claim about source
dependency, release chronology, or a fixed project roadmap.

## Conceptual Relationships

The same concepts meet at different boundaries:

```text
                 protocol meaning
        ┌────────────┼─────────────┐
        │            │             │
       ASN.1       TLS         HTTP semantics
        │            │          ┌──┴───┐
        │            │        HTTP/2 HTTP/3
        │            │          │      │
        │            │        HPACK   QUIC
        │            │                 │
        └──────┬─────┴─────────────────┘
               │
       representation / crypto
          │             │
        payload        crypto
                         │
                   TLS / QUIC
                         │
                  transport execution
                         │
                   network_server
                         │
                 TCP / UDP / I/O
                         │
                    PCAPNG
```

This diagram is a conceptual map, not a call graph. Each topic owns its own
semantics; shared substrates do not absorb the meaning of their consumers.

## Reading Individual Topics

The topic documents start with the question being studied, then build toward
the implementation model and a concrete example. Source names are included
when they help navigate the code. For directory identity and exact source
organization, follow the corresponding source-tree README. For relationships
that cross module boundaries, follow `/review`.

The guide defines the writing conventions: [Document Guide](guide/document-guide.md).

## Working Drafts

Important reasoning that has not yet found a stable topic owner is preserved
under [`draft/`](draft/README.md). Drafts are exploratory notes, not final
architecture claims. Move or compress their stable concepts into the document
that owns the subject.
