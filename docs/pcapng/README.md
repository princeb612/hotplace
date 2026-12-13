# PCAPNG — Study & Verification

```text
┌──────────────────────────────────────┐
│ hotplace study                       │
│ Edition 1 · Revision 1132            │
│ Source base : Revision 1132          │
│ Documented with GPT-6                │
│ — study, reconstruction & review     │
└──────────────────────────────────────┘
```

## Context

PCAPNG is not treated as a binary collection to be packaged with the documentation. The repository captures are **development and verification traces** connecting implementation work with real wire traffic.

The large `.pcapng` files remain in the source repository. This document records their role and provides source-relative anchors.

## Why capture belongs in the study map

A protocol implementation can pass unit tests and still behave differently on the wire when it meets a real peer. Captures provide the missing connection between **what the code is expected to do** and **what actually happened during interoperability**.

```text
protocol idea
    ↓
implementation
    ↓
real peer / client
    ↓
wire behavior
    ↓
PCAPNG
    ↓
analysis / replay / regression
```

PCAPNG is therefore documented as a cross-cutting verification boundary, not as another protocol layer. The protocol documents explain the meaning of the captured traffic; this document explains how the observation becomes reusable evidence.

## Conceptual

The actual development loop is closer to:

```text
                protocol study
                     │
                     ▼
               implementation
                     │
                     ▼
                 trial TLS
                     │
          ┌──────────┼──────────┐
          ▼          ▼          ▼
        curl     openssl      applet
                  s_client
          │          │          │
          └──────────┼──────────┘
                     ▼
                PCAPNG capture
                     │
          ┌──────────┴──────────┐
          ▼                     ▼
      debug evidence       packet analysis
      sslkeylog match
          │                     │
          └──────────┬──────────┘
                     ▼
              implementation
                verification
                     │
                     ▼
               capture-replay
                     │
                     ▼
              regression vector
```

There are therefore two distinct uses.

### Development capture

During implementation, a capture records what the newly developed protocol stack actually did on the wire.

For the trial TLS server, the repository contains traces where the server is started with the trial adapter (`-T`) and then exercised by external clients.

Example:

```text
test/testcase/tls/http/
  curl_http1_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.pcapng
  README_curl_http1_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_server.md
  README_curl_http1_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_client.md
```

The server-side debug trace records:

```text
./test-httpserver1.exe -r --debug -T   -cs TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 -k &
```

The corresponding client trace records the real curl invocation with `SSLKEYLOGFILE`, making the capture useful not only as packets but as a cross-check between encrypted traffic, negotiated parameters, and debug output.

The same pattern appears in the ML-DSA server captures:

```text
test/applet/tlsserver/pcap/
  tlsserver-mldsa.pcapng
  README_server-mldsa.md

test/applet/httpserver1/pcap/
  httpserver1-mldsa.pcapng
  README_server-mldsa.md

test/applet/httpserver2/pcap/
  httpserver2-mldsa.pcapng
  README_server-mldsa.md
```

The server traces explicitly show the trial adapter:

```text
./test-tlsserver.exe -r -d -T -cert mldsa &
./test-httpserver1.exe -r -d -T -cert mldsa &
./test-httpserver2.exe -r -d -T -cert mldsa &
```

These README files are important because they preserve the surrounding execution/debug context that a binary capture alone cannot explain.

### Capture analysis

The accompanying markdown traces contain detailed protocol records, handshake decoding, cipher/group selection, and application traffic. In the TLS HTTP example, the client side uses:

```text
SSLKEYLOGFILE=sslkeylog curl ...
```

while the server-side trace records the trial TLS processing and negotiated cipher suite.

This creates a particularly valuable three-way correspondence:

```text
wire capture
     ↕
sslkeylog
     ↕
trial TLS debug trace
```

That correspondence is a living development artifact: it lets implementation changes be compared against both protocol semantics and observed traffic.

## Cross-Topic Study

PCAPNG is a verification boundary shared by the protocol topics rather than another protocol layer. It connects observed wire traffic to the protocol-specific state machines and, where available, deterministic replay vectors.

```text
implementation / interoperability
            │
            ▼
         PCAPNG
            │
      ┌─────┼─────────┐
      ▼     ▼         ▼
     TLS   QUIC    HTTP/2 / HTTP/3
      │     │         │
      └─────┼─────────┘
            ▼
     protocol replay
            │
            ▼
       test result
```

The important distinction is between three verification forms:

- **Deterministic vectors** verify known protocol constructions or byte sequences.
- **Interoperability captures** show that the implementation can exchange real traffic with external implementations.
- **Capture replay** turns selected observations into repeatable regression input.

The PCAPNG document therefore records the observation/reproduction boundary. The TLS, QUIC, HTTP/2, and HTTP/3 documents remain responsible for explaining what their protocol-specific replay means.

## Capture-Replay

Once real traffic became useful and stable, some captures were promoted into reproducible test vectors.

The TLS/DTLS replay implementation is:

```text
test/testcase/tls/testvector_pcap.cpp
```

That runner imports SSL key-log material, attaches it to a TLS session, reads the YAML-described TLS/DTLS records, and replays those records through the TLS session. A separate QUIC/HTTP/3 capture runner is located at `test/testcase/quic/testvector_pcap.cpp`; its narrower behavior is described below.

The current YAML vectors include:

```text
testvector_pcap_dtls12.yml
testvector_pcap_http.yml
testvector_pcap_tls12.yml
testvector_pcap_tls13.yml
testvector_pcap_tls13_mlkem.yml
```

Representative captures include:

```text
test/testcase/tls/dtls12/dtls12.pcapng

test/testcase/tls/http1.pcapng

test/testcase/tls/tls12/
  tls12etm_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256.pcapng

test/testcase/tls/tls13/
  tls13_TLS_AES_128_GCM_SHA256.pcapng

test/testcase/tls/tls13/
  tls13_TLS_AES_128_CCM_SHA256_MLKEM512.pcapng
```

The MLKEM vector set extends the same capture-replay idea across multiple TLS 1.3 hybrid groups. This is an important sign that PCAP-based verification became part of the implementation's regression machinery rather than remaining only a debugging convenience.

### Capture Is a Boundary-Aware Test Vector

The capture-replay path does not simply feed a `.pcapng` file back into a socket. The repository converts the relevant observed protocol units into YAML test-vector items and feeds those units into protocol-specific readers.

```text
real wire traffic
      ↓
   PCAPNG
      ↓
protocol observation / annotation
      ↓
YAML test vector
      ↓
protocol-specific replay
      ├── TLS / DTLS → tls_session
      └── HTTP/3 → QUIC packet reader + QUIC/TLS sessions
      ↓
protocol state / alerts
      ↓
test_case result
```

This distinction is important: the regression artifact preserves **protocol boundaries** rather than depending on the original network timing or socket behavior.

### TLS / DTLS Replay

`test/testcase/tls/testvector_pcap.cpp` reads a `PCAP SIMPLE` YAML example. Each item supplies a direction and a hexadecimal record. The runner creates a `tls_session`, imports the listed SSL key-log secrets, and passes each record to the TLS session.

```text
YAML example
 ├── protocol: TLS / DTLS
 ├── secrets
 └── items
       ├── dir: from_client / from_server
       └── record: hexadecimal bytes
                 ↓
          base16_decode
                 ↓
             dump_record
                 ↓
           tls_session
                 ↓
             alert check
                 ↓
            test result
```

The key log is therefore not the packet payload itself. It is auxiliary state that makes encrypted traffic interpretable by the TLS session during replay.

### HTTP/3 / QUIC Replay

The QUIC capture test uses the same general fixture shape but has a narrower active path. `test/testcase/quic/testvector_pcap.cpp` creates both a TLS session and a QUIC session, attaches the SSL key-log importer to both, and processes YAML items according to their protocol field.

For `QUIC` items, the hexadecimal packet data is decoded and passed to `quic_packets::read()`. For item-level `TLS 1.3` records, the active handler returns `errorcode_t::do_nothing`; the TLS-record parser call is commented out.

```text
HTTP/3 capture
      ↓
YAML
      ├── QUIC packet item
      │       ↓
      │   quic_packets::read()
      │       ↓
      │   QUIC packet / CRYPTO / STREAM processing
      │
      └── TLS 1.3 item
              ↓
          do_nothing (record parsing inactive)
```

The accompanying `testvector_pcap_http3.yml` records the observed sequence of QUIC Initial/Handshake/Application packets, CRYPTO frames, ACKs, STREAM frames, and other transport activity. The active replay handler does not call `http3_frame::read()` or QPACK decoding, so the fixture verifies the QUIC packet/stream boundary for a capture containing HTTP/3 traffic, not HTTP/3 frame interpretation or request dispatch. This makes the HTTP/3 vector useful for studying how several lower framing layers coexist:

```text
UDP datagram
    ↓
QUIC packet
    ↓
QUIC frame
    ├── CRYPTO
    │     ↓
    │   TLS handshake bytes
    │
    └── STREAM
          ↓
       HTTP/3 stream data
```

The capture therefore complements the network-server framing model: it preserves concrete examples of the boundaries that the protocol stack must interpret. For the current HTTP/3 vector, the replay path is a QUIC/TLS protocol test path; it should not be read as evidence that HTTP/3 request dispatch is already connected to `http_server`.

### Why Capture-Replay Matters

A live interoperability test answers:

> Does the implementation communicate correctly with an external peer?

Capture-replay answers a different question:

> Does the implementation continue to interpret a previously observed protocol sequence in the expected way?

The two forms are complementary:

```text
external peer
     ↓
 live interoperability
     ↓
 captured behavior
     ↓
 reproducible vector
     ↓
 implementation regression
```

This is especially useful when protocol state is complicated or encrypted. The captured sequence and corresponding key material make a previously observed interaction reproducible without requiring the original external peer to be present.


## Development → Verification

The resulting history can be summarized as:

```text
early protocol development
          ↓
       capture
          ↓
 packet/debug analysis
          ↓
 trial TLS server
          ↓
 real client verification
 curl / openssl s_client
          ↓
 PCAPNG + README + sslkeylog
          ↓
 stable capture selected
          ↓
 testvector_pcap
          ↓
 capture-replay
          ↓
 regression / side-effect verification
```

This is the meaningful role of PCAPNG in hotplace: it connects implementation work, real external interoperability, debugging evidence, and later regression testing.

## Source anchors

The binary captures remain outside the documentation package. Use the repository paths below to reach them:

```text
test/testcase/tls/http/
test/testcase/tls/dtls12/
test/testcase/tls/tls12/
test/testcase/tls/tls13/

test/testcase/tls/testvector_pcap.cpp
test/testcase/quic/testvector_pcap.cpp
test/testcase/quic/testvector_pcap_http3.yml
test/testcase/tls/testvector_pcap_dtls12.yml
test/testcase/tls/testvector_pcap_http.yml
test/testcase/tls/testvector_pcap_tls12.yml
test/testcase/tls/testvector_pcap_tls13.yml
test/testcase/tls/testvector_pcap_tls13_mlkem.yml

test/applet/tlsserver/pcap/
test/applet/httpserver1/pcap/
test/applet/httpserver2/pcap/
```

A separate QUIC/HTTP/3 capture path also exists:

```text
test/testcase/quic/http3/http3.pcapng
```

It should be read together with the QUIC/HTTP/3 study material rather than interpreted as proof of a complete HTTP/3 implementation.

## Reading a Capture

A PCAPNG file is an observation of one concrete exchange. It is useful for
studying packet boundaries, transport behavior, TLS record flow, and the
relationship between encrypted traffic and key-log material. It is not the
protocol implementation and does not establish broad interoperability by
itself.

A useful reading sequence is:

```text
capture file
    ↓
packet / datagram boundaries
    ↓
transport and protocol decoding
    ↓
TLS key-log context, when applicable
    ↓
selected record / packet replay
    ↓
interpret the observed state transition
```

The repository's TLS/DTLS replay examples and QUIC capture replay illustrate
different layers. TLS/DTLS replay feeds record-oriented inputs into TLS
processing. The QUIC replay associated with an HTTP/3 capture processes QUIC
packets and CRYPTO/STREAM frames; it does not by itself decode HTTP/3 frames
or QPACK field sections.

External client/server traces, including Trial server, `curl`, and
`openssl s_client` exchanges, are useful because they preserve the actual
conditions of a specific interaction. Read the peer direction, protocol
version, adapter, and capture scope before drawing a conclusion from one
trace.


- Large PCAPNG binaries are **not included in the docs package**.
- Source-relative paths are retained as navigation anchors.
- Development captures document real trial TLS/server verification.
- `curl` and `openssl s_client` provide external interoperability checks.
- `-T` traces identify the trial TLS adapter path.
- README/debug traces preserve surrounding execution context.
- SSL key-log material connects encrypted captures with TLS processing.
- `test/testcase/tls/testvector_pcap.cpp` and TLS/DTLS YAML vectors provide TLS/DTLS replay coverage; `test/testcase/quic/testvector_pcap.cpp` and `testvector_pcap_http3.yml` provide QUIC packet/stream replay for an HTTP/3 capture, not HTTP/3 frame/QPACK decoding.
- TLS 1.2, TLS 1.3, DTLS 1.2, HTTP, and TLS 1.3 MLKEM captures participate in this verification history.

PCAPNG is therefore best understood as a **development → interoperability → analysis → regression** artifact.
