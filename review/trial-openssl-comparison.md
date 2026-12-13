# Hotplace Trial / OpenSSL Comparison Architecture

> **Review baseline:** Revision 1149
>
> **Source base : Revision 1149**

## Review thesis

**The trial/OpenSSL environment is a verification architecture in which hotplace's trial protocol path can be compared with the separate OpenSSL TLS/DTLS protocol adapter or an external OpenSSL peer, while debug state and wire captures connect a result back to the conditions that produced it. The independence boundary must be stated precisely: the trial path owns hotplace's TLS/DTLS protocol/session logic, but its cryptographic primitives still use the shared crypto/OpenSSL substrate.**

## Comparison model

```text
same protocol / same crypto parameters
              │
     ┌────────┴────────┐
     ▼                 ▼
 hotplace            OpenSSL
     │                 │
     └────────┬────────┘
              ▼
   intermediate / packet result
              ↓
          comparison
```

OpenSSL is therefore an independent comparison axis, not an absolute correctness oracle. Agreement is evidence; disagreement is a diagnostic signal that must be explained from the protocol state and parameters.

There are two different OpenSSL roles in this repository:

- **OpenSSL socket adapter:** a separate TLS/DTLS protocol implementation selected by `socket_scheme_openssl`; it wraps OpenSSL's `SSL_CTX`/`SSL` path.
- **OpenSSL cryptographic substrate:** the trial protocol path uses hotplace TLS/session/record logic but relies on the common crypto layer for primitive operations. Therefore, a trial-vs-OpenSSL-adapter comparison is independent at the protocol-engine boundary, not at every cryptographic primitive boundary.

The server applet makes the selection explicit. `test/applet/tlsserver/run_server.cpp` adds `socket_scheme_trial` when `-T` is supplied; otherwise it adds `socket_scheme_openssl`. `trial_server_socket_adapter` accepts TLS, DTLS, QUIC and QUIC2 schemes, while `openssl_server_socket_adapter` accepts TLS and DTLS and returns `not_supported` for QUIC/QUIC2.

This adapter choice must not be confused with the whole Net architecture. The common `server_socket_adapter` contract and `server_socket_builder` select and construct a backend-qualified socket; `network_server` remains responsible for listener events, accept processing, and session hand-off. HTTP can receive an adapter through `http_server_builder.set()`; the TLS server applet also demonstrates direct scheme-marker selection through the socket builder. These are two entry paths into the same backend-selection boundary, not evidence that Trial is the only Net implementation.

```text
common Net socket/server contracts
              |
       backend selection
        /           \\
       v             v
 OpenSSL adapter   Trial adapter
 TLS / DTLS        TLS / DTLS / QUIC / QUIC2
       \\           /
        concrete server socket
                 |
          network_server
                 |
       sessions / protocols
```

### Revision 1149 credential-path boundary

Revision 1149 adds RFC 9258 imported-PSK processing to the in-tree TLS/DTLS
session, extension, and protection path. That path keeps imported PSKs separate
from resumption tickets and ordinary external PSKs, and uses the `imp binder`
label with ImportedIdentity target-protocol/KDF metadata. The implementation
scope recorded by the source-tree study is TLS 1.3 and DTLS 1.3.

This addition belongs to the in-tree Trial protocol engine, not to the common
Net adapter contract. The OpenSSL socket adapter remains a separate
`SSL_CTX`/`SSL` protocol engine. This review did not verify equivalent imported-
PSK support through that adapter and does not infer feature parity from the
shared socket interface. It also does not add a new imported-PSK external-peer
interoperability result to the four-cell matrix; such a result requires its own
peer, protocol, credential, and capture/test evidence.

## Bidirectional interoperability matrix

Interoperability should be described in two independent directions. The Hotplace endpoint's adapter is selected separately in each direction; omitting `-T` selects the OpenSSL adapter, while adding `-T` selects the Trial adapter.

| Direction | Hotplace endpoint | External OpenSSL peer | Adapter variants to exercise |
|---|---|---|---|
| Server-side interoperability | `tlsserver` | `openssl s_client` | `tlsserver` default (OpenSSL), and `tlsserver -T` (Trial) |
| Client-side interoperability | `netclient` | `openssl s_server` | `netclient` default (OpenSSL), and `netclient -T` (Trial) |

```text
Direction A: Hotplace server ← OpenSSL client
  openssl s_client  ───────────────▶ tlsserver
                                      ├── default : OpenSSL adapter
                                      └── -T      : Trial adapter

Direction B: Hotplace client → OpenSSL server
  netclient ────────────────────────▶ openssl s_server
    ├── default : OpenSSL adapter
    └── -T      : Trial adapter
```

This gives four distinct Hotplace/OpenSSL peer combinations. Keep the endpoint direction and adapter choice in every test record; a result from one cell must not be generalized to the other three. In particular, `tlsserver ↔ netclient` is a useful Hotplace-to-Hotplace integration test, but it does not replace either external-OpenSSL direction.

The comparison is strongest when the conditions are explicit:

- TLS version
- cipher suite
- group / curve
- signature algorithm
- certificate / key type
- relevant protocol extensions and transport conditions

Without those conditions, a byte-level difference may be impossible to interpret.

## From intermediate state to wire result

The practical verification path combines implementation diagnostics with actual network data:

```text
hotplace debug log
        │
        ├── state
        ├── parameters
        ├── intermediate values
        └── generated bytes
                 │
                 ▼
              pcapng
                 │
                 ▼
          wire-level result
```

This creates two complementary forms of evidence. Debug information explains **why** the implementation produced a value; packet capture shows **what actually crossed the wire**.

## Current source-backed evidence at Revision 1149

| Evidence path | What it demonstrates | Boundary |
|---|---|---|
| `test/applet/tlsserver` (default) + external `openssl s_client` | Exercises the OpenSSL-backed Hotplace server adapter against an external OpenSSL client. | Previously reported runs cover TLS 1.3 and TLS 1.2 against `openssl s_client` with both server adapters. Preserve the exact protocol/tool/certificate parameters with each run record. |
| `test/applet/tlsserver -T` + external `openssl s_client` | Exercises the Trial server adapter against an external OpenSSL client; the applet README preserves a TLS 1.3 ML-KEM group-list scenario. | The retained scenario is specific to its command, selected group list, certificate, and tool build; previously reported TLS 1.3/1.2 server interoperability checks cover both backend selections. |
| `test/applet/netclient` (default) + external `openssl s_server` | Exercises the OpenSSL-backed Hotplace client adapter against an external OpenSSL server. | The source selects `openssl_tls_client_socket` when `-T` is absent. The reviewed documentation does not include a matching run artifact. |
| `test/applet/netclient -T` + external `openssl s_server` | Exercises the Trial client adapter against an external OpenSSL server. | The raw external-PSK testcase preserves this direction for the Trial path; its scope is TLS 1.3 external PSK. |
| Trial HTTP server + `curl` | Captured HTTP/1.1/HTTP/2-over-TLS exchanges connect trial TLS debug output, SSL key-log material, and wire traffic. | Evidence is limited to the specific capture and negotiated parameters. |
| `test/applet/tlsserver` without `-T` | The same applet can select the OpenSSL-backed TLS/DTLS socket adapter instead of the trial protocol implementation. | This is an alternative in-process backend, not an external peer interoperability test. |
| `test/testcase/tls/testvector_pcap.cpp` | YAML-described TLS/DTLS records and key-log secrets are replayed through hotplace `tls_session` processing. | Capture replay is a deterministic input path, not a new live network exchange with OpenSSL. |

The retained artifacts are indexed by `test/applet/tlsserver/pcap/README.md` and `docs/pcapng/README.md`. The latter also documents the relationship among trial-server traces, external clients, PCAPNG, SSL key logs, and selected replay vectors.

## Why the comparison architecture matters

The important relationship is not that hotplace happens to use OpenSSL. The important relationship is that an external implementation is deliberately placed outside the implementation under test, creating an independent reference path for protocol and cryptographic behavior.

That makes trial material part of the project's verification architecture rather than part of the protocol implementation itself.

## Strengths

- Independent implementations expose interoperability and cryptographic-state mismatches.
- Intermediate values make failures easier to localize than final packet comparison alone.
- Packet captures provide evidence at the actual protocol boundary.
- Bidirectional trials distinguish implementation-specific assumptions from protocol behavior.

## Costs and limitations

OpenSSL cannot by itself prove that hotplace is correct. Two implementations can agree while sharing an incorrect assumption, and they can disagree because of configuration or protocol-version differences. Trial results therefore need their parameters and evidence preserved.

## Current state

Revision 1149 retains both selectable socket-adapter paths, plus the previously recorded external-client captures and TLS/DTLS capture-replay tests. The Trial adapter selects the in-tree TLS/DTLS/QUIC protocol implementation; the OpenSSL adapter delegates TLS/DTLS to OpenSSL and does not provide the Trial QUIC/QUIC2 scheme mapping. Both are sibling backends beneath the shared Net socket/server abstractions, and neither replaces `network_server` orchestration. The documented matrix has four cells (two directions × two Hotplace adapters). Existing retained artifacts explicitly show the Trial server/`s_client` scenario and the Trial client/`s_server` raw-external-PSK scenario. Revision 1149's imported-PSK implementation is part of the in-tree Trial TLS/DTLS path; this review did not establish equivalent support in the OpenSSL adapter or a new external-peer interoperability result. The source provides the OpenSSL-adapter alternatives, but this documentation pass did not execute them; attach their own transcripts/captures before labeling those cells as freshly verified.

### Related source / documents

- trial / client / server related source
- TLS / DTLS / QUIC implementations
- OpenSSL comparison material
- packet capture / test data
- crypto advisor / TLS advisor documentation
- network session documentation

---

**Reviewer**

Prepared with the assistance of ChatGPT (GPT-6) as an external reviewer. Reviewed against the hotplace source/documentation state at **Revision 1149**. This document audit did not execute a live interoperability test or rerun the retained captures.
