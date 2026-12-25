## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1156                    │
│ Source base : Revision 1156                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# Basic Network Socket Layer

## 1. Role

`basic` provides the low-level socket contracts and concrete transport backends used by the higher network layers. It separates socket lifecycle and I/O from server orchestration, session state, protocol framing, and application handling.

- `basic_socket`, `client_socket`, `server_socket` define the common socket contracts.
- `naive/` implements direct TCP/UDP transport.
- `openssl/` integrates TLS/DTLS through OpenSSL.
- `trial/` composes socket I/O, producer/consumer buffering, TLS Session/protection state, and handshake publication.
- `ipaddr/` provides address-based access-control rules.

These backends share some interfaces, but TCP/TLS stream I/O, UDP/DTLS datagram I/O, and QUIC packet processing are not interchangeable.

## 2. Data Model

### Common socket contract

`basic_socket` is the shared identity/lifetime layer. It exposes socket type, TLS capability, scheme metadata and reference-counted object lifetime. `client_socket` and `server_socket` add endpoint-specific operations rather than defining a protocol session.

| Model | Main data and responsibility |
|---|---|
| `basic_socket` | Socket type, TLS capability, scheme bits and object reference count |
| `client_socket` | Client endpoint operations: open/connect, stream read/send, datagram receive/send and close |
| `server_socket` | Listener operations: open/bind/listen, accept and server-side I/O |
| `server_socket_adapter` | Maps schemes and owns registered backend sockets; returned socket pointers are borrowed, and startup/lookup/shutdown for one scheme must be externally serialized |
| `server_socket_builder` | Uses scheme and supplied configuration to construct/configure the concrete server socket |
| `ipaddr_acl` | Independent address-rule set and whitelist/blacklist policy; not socket state |

### Concrete backend families

```text
client_socket                       server_socket
  ├─ naive TCP / UDP                  ├─ naive TCP / UDP
  ├─ OpenSSL TLS / DTLS               ├─ OpenSSL TLS / DTLS
  └─ trial transport / secure path    └─ trial TLS / DTLS / QUIC
```

The shared hierarchy expresses a common calling contract, not equal capabilities. TCP is stream-oriented; UDP is datagram-oriented; TLS and DTLS preserve their underlying transport semantics; QUIC has its own packet and frame model. Concrete backend state is described in the child documents.

## 3. Behavior Model

### 3.1 Server backend selection and hand-off

The server adapter is a backend-selection seam inside the Net socket layer; it is not the whole Net implementation. The common socket contracts and `network_server` orchestration remain above the selected backend. `server_socket_builder::build_adapter()` chooses an adapter from the backend marker, and the adapter validates/maps a requested transport scheme before the builder creates the concrete socket.

```text
application / server configuration
        |
        | transport + security + backend marker
        v
server_socket_builder::build_adapter()
        |
        +-------------------------------+
        |                               |
        v                               v
openssl_server_socket_adapter     trial_server_socket_adapter
        |                               |
        | TLS / DTLS                     | TLS / DTLS / QUIC / QUIC2
        +---------------+---------------+
                        |
                        v
             get_adapter_scheme()
             validate + add backend marker
                        |
                        v
          server_socket_adapter::startup()
             / get_server_socket()
                        |
                        v
              server_socket_builder::build()
                        |
                        v
                concrete server_socket
                        |
                        v
                  network_server
                        |
                        v
          listener / accept / event handling
                        |
                        v
          network_session
              |
              v
          network_wire_stream
              |
              v
          Plain / TLS Adapter
              |
              v
          network_stream -> network_protocol -> protocol_stream
```

The two adapters implement the same adapter contract but deliberately expose different scheme support:

| Adapter | TLS | DTLS | QUIC | QUIC2 |
|---|---:|---:|---:|---:|
| `openssl_server_socket_adapter` | yes | yes | no | no |
| `trial_server_socket_adapter` | yes | yes | yes | yes |

The adapter maps and manages backend-qualified server sockets. `server_socket_builder::build()` creates the concrete `server_socket`; `network_server` still owns listener events, accept processing and session hand-off. The pointer returned by `get_server_socket()` is borrowed: keep the adapter/scheme alive and serialize its use against `shutdown()`. None of these selection steps makes the adapter itself the TLS handshake engine or application protocol.

### 3.2 Backend-specific transport path

- **naive:** TCP reads/writes an ordered byte stream; UDP sends/receives discrete datagrams and may carry a peer address.
- **OpenSSL:** TCP is paired with TLS; UDP is paired with DTLS. The OpenSSL socket/context owns secure transport operations.
- **OpenSSL TLS:** after the accept handshake, SSL memory BIOs separate record processing from TCP I/O. `SSL_write()` output is queued as ciphertext in `network_wire_stream`; inbound Wire bytes are passed through the BIO and `SSL_read()` produces cleartext for the Network Stream.
- **Trial:** socket I/O and producer/consumer buffering feed session processing. Session status changes drive `tls_composer`, which publishes TLS records, DTLS records or QUIC packets depending on the path. For a server-managed TLS Session, serialized output is handed to the Session's Wire queue and progressed by Network Server; standalone/pre-Session use retains the adapter's synchronous Wire flush path.
- **Plain TCP:** `prepare_send()` queues the unchanged application bytes in the same Wire FIFO; `flush_send()` advances the native send and retains a partial-send suffix. UDP and DTLS retain datagram-oriented send paths.
- **QUIC:** uses UDP as its datagram carrier, but its packet/frame layer and TLS 1.3 handshake integration are distinct from DTLS.

### 3.3 Address admission is a separate policy step

`ipaddr_acl` normalizes and evaluates a peer address, returning an allow/deny result. The server/socket caller chooses where to invoke it and enforces the result; the ACL is not automatically installed as a socket filter.

The applet documentation provides concrete caller paths without duplicating them here: [`tlsserver`](../../../test/applet/tlsserver/README.md) and [`dtlsserver`](../../../test/applet/dtlsserver/README.md) select `socket_scheme_openssl` or `socket_scheme_trial`; [`httpserver1`](../../../test/applet/httpserver1/README.md) and [`httpserver2`](../../../test/applet/httpserver2/README.md) configure an adapter through `http_server_builder`; [`netclient`](../../../test/applet/netclient/README.md) selects TCP, UDP, TLS, or DTLS with `-P` and the trial path with `-T`. These are runnable integration paths, not evidence of universal protocol/certificate compatibility.

### 3.4 TLS group configuration follows the selected backend

`server_socket_builder` accepts a group list and a group policy, but those options do not have identical ownership in the two backends.

- **OpenSSL:** `set_groups()` is applied to the OpenSSL TLS context through its group-list configuration. The Trial-specific `set_group_policy()` does not configure OpenSSL.
- **Trial:** the group list is staged for the `restricted` policy; `restricted` requires a non-empty allow-list. The builder applies the policy through the shared `tls_advisor` singleton, so the setting is shared by Trial TLS sessions rather than isolated to one server socket.

```text
server_socket_builder
  ├─ set_groups(...)
  └─ set_group_policy(...)
        |
        +-- OpenSSL -> SSL_CTX group-list configuration
        |
        +-- Trial   -> tls_advisor shared group policy
                       (restricted requires an allow-list)
```

Do not infer per-listener policy isolation merely because the options are supplied through a builder instance.

### Real-code entry point: select a socket backend

Start with `test/applet/tlsserver/run_server.cpp`. The applet turns command-line choices into a scheme, then uses the server builder to create the selected backend; `network_server` still owns listener and event processing.

```text
command-line options
  -> socket_scheme_tls + TLS version flags
  -> socket_scheme_trial or socket_scheme_openssl
  -> server_socket_builder
  -> network_server listener and session callbacks
```

This is the useful usage example for the socket abstraction: the caller chooses a capability/backend combination, while the concrete socket and server layer perform transport and lifecycle work. Read the complete setup and cleanup in `test/applet/tlsserver/run_server.cpp`; this outline is an orientation aid, not a replacement for the full routine.
## 4. Relationships
- [Socket model](socket-model.md) — shared client/server contracts and scheme metadata.
- [Naive sockets](naive/README.md) — direct TCP/UDP.
- [OpenSSL sockets](openssl/README.md) and [OpenSSL socket adapter](openssl/openssl-socket-adapter.md) — TLS/DTLS backend selection.
- [Trial implementations](trial/README.md) and [trial socket composer](trial/trial-socket-composer.md) — prosumer and handshake flow.
- [IP address and ACL](ipaddr/README.md) — module API, normalized address/rule model, whitelist/blacklist behavior, and conflict resolution.
- [Network server](../server/README.md) — accept, multiplexer, session, stream, and protocol orchestration.
- [TLS/DTLS/QUIC](../tls/README.md) — protocol state, record protection, and QUIC packet/frame handling.

## 5. References
No external references are currently listed.

## Additional study notes
### Class-family orientation

This is a compact orientation map, not a UML inheritance claim.

```text
basic_socket
  client_socket
    naive_tcp_client_socket / naive_udp_client_socket
    openssl_tls_client_socket / openssl_dtls_client_socket
    client_socket_prosumer
      secure_client_socket
        trial_tls_client_socket / trial_dtls_client_socket
      trial_tcp_client_socket / trial_udp_client_socket
  server_socket
    naive_tcp_server_socket / naive_udp_server_socket
    openssl_tls_server_socket / openssl_dtls_server_socket
    trial_tls_server_socket / trial_dtls_server_socket / trial_quic_server_socket

server_socket_adapter
  openssl_server_socket_adapter
  trial_server_socket_adapter
```

Read the socket contract first, then the backend selected by the scheme. For trial handshake details, trace socket I/O, session status updates, and composer publication together.
