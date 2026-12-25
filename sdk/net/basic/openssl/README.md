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
# OpenSSL secure sockets

## 1. Role

`sdk/net/basic/openssl` provides the OpenSSL-backed TLS/DTLS socket implementations and the server adapter that selects them for a requested secure scheme. It connects native socket I/O with OpenSSL context and per-connection protocol state; the protocol message/session model itself belongs under `sdk/net/tls/`.

## 2. Data Model

```text
reusable configuration: openssl_tls_context / SSL_CTX
per-connection state:   openssl_tls wrapper + SSL/session
transport endpoint:     concrete TLS or DTLS socket
factory boundary:       openssl_server_socket_adapter
```

`openssl_tls_context` holds reusable OpenSSL configuration: TLS/DTLS method, protocol-version bounds, certificate/private key, cipher/group configuration and peer-verification settings. The wrapper and concrete socket bind that configuration to endpoint-specific SSL/session operations. The adapter maps schemes and delegates lifecycle integration; the builder configures the concrete socket. Neither is the TLS record state machine.

## 3. Behavior Model

### 3.1 Scheme selection and transport

`openssl_server_socket_adapter::get_adapter_scheme` accepts TLS and DTLS schemes and adds the `socket_scheme_openssl` backend marker. QUIC and QUIC2 are not supported by this adapter. The subsequent server-socket builder chooses the concrete class from the transport scheme and backend marker.

- **TLS** is selected as a stream-oriented TCP secure socket. The accepted connection carries an ordered byte stream, and TLS state is managed by the OpenSSL-backed socket/context.
- **DTLS** is selected as a datagram-oriented UDP secure socket. Datagram boundaries and peer addressing remain relevant; it is not just TLS over a UDP socket. The current OpenSSL context setup uses `DTLS_method()` and sets a DTLS 1.2 minimum; do not infer a DTLS 1.3 ceiling from that minimum alone.
- **QUIC/QUIC2** are not handled by this adapter. Their transport and TLS-handshake integration is in the trial/QUIC path and `sdk/net/tls/quic/`.

### 3.2 Connection to the network server

```text
HTTP/server configuration
  │ chooses an adapter implementation
  ▼
openssl_server_socket_adapter
  │ maps TLS/DTLS scheme to OpenSSL backend
  ▼
server_socket_builder
  │ creates configured secure server socket
  ▼
network_server
  │ accept/event handling and session hand-off
  ▼
network_session
  ▼
network_wire_stream (raw TCP bytes)
  ▼
OpenSSL Adapter (BIO / SSL)
  ▼
network_stream (cleartext)
  ▼
shared network_protocol / protocol_stream
```

The adapter is the configuration/factory boundary; `network_server` owns the broader server lifecycle and event/session orchestration. For HTTP, `http_server_builder` chooses and configures the adapter, while the HTTP server supplies protocol-level behavior above the network layer.

### 3.3 TLS stream I/O and the Wire FIFO

After the blocking OpenSSL accept handshake completes, the TLS socket switches its SSL object to memory BIOs for the event-driven application-data path. Inbound TCP bytes are fed to the BIO by `server_socket::read_wire()`; `SSL_read()` produces cleartext that `server_socket::transfer_wire_read()` places in the Network Stream Read Queue.

For outbound application data, `openssl_tls::send_buffered()` calls `SSL_write()`, drains the generated ciphertext from the write BIO, and appends it to the socket context's `network_wire_stream` Send Queue. `flush_send()` advances the native TCP send and preserves any unsent suffix for a later continuation. Thus TLS record construction and native socket transmission are separate steps.

```text
TCP receive -> Wire Read Queue -> BIO -> SSL_read -> Network Read Queue

Application data -> SSL_write -> ciphertext -> Wire Send Queue
                                            |
                                            v
                                      flush_send()
                                            |
                                            v
                                         TCP send
```

This queued path describes OpenSSL TLS over TCP. DTLS remains datagram-oriented and uses its peer-address-aware socket operations.

### 3.4 ALPN boundary

The current adapter implementation explicitly handles `h2` by enabling HTTP/2 ALPN on the TLS server socket context. Other protocol strings return `not_supported`. Do not describe this method as a general arbitrary-ALPN registry without checking the implementation.

### Real-code example: select OpenSSL for TLS or DTLS

`test/applet/tlsserver/run_server.cpp` is the real TLS caller: it adds `socket_scheme_openssl` when the trial option is not selected, then builds a server socket and passes it to `network_server`. The OpenSSL adapter maps TLS to a stream-oriented secure socket and DTLS to a datagram-oriented secure socket; it does not handle QUIC/QUIC2.

```text
TLS option -> socket_scheme_tls + socket_scheme_openssl -> TCP/TLS socket
DTLS option -> socket_scheme_dtls + socket_scheme_openssl -> UDP/DTLS socket
QUIC option -> not this adapter; follow the trial/QUIC path
```

Use the applet for the caller/configuration boundary and the adapter document for scheme mapping. A successful TLS applet run does not establish DTLS or QUIC support.

## 4. Relationships
- `openssl_tls_client_socket.hpp/.cpp`, `openssl_tls_server_socket.hpp/.cpp`
- `openssl_dtls_client_socket.hpp/.cpp`, `openssl_dtls_server_socket.hpp/.cpp`
- `openssl_tls_context.hpp/.cpp`, `openssl_tls_context_sdk.cpp`
- `openssl_server_socket_adapter.hpp/.cpp`
- `../server_socket_adapter.hpp/.cpp` and `../server_socket_builder.hpp/.cpp` — common adapter and concrete-socket selection.
- [Naive sockets](../naive/README.md) — direct TCP/UDP transport without secure protocol state.
- [Trial implementations](../trial/README.md) and [trial socket composer](../trial/trial-socket-composer.md) — separate experimental TLS/DTLS/QUIC composition.
- [Network server](../../server/README.md) — event/session orchestration above the selected server socket.
- [TLS/DTLS/QUIC implementation](../../tls/README.md) — protocol messages, protection, and session behavior.
- [Certificate-generation instructions](../../../../etc/cert/README.md) and [self-signed certificate](self-signed-certificate.md) — local certificate setup.

## 5. References
No external references are currently listed.
