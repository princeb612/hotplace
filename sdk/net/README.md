## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1156                    │
│ Source base : Revision 1156                  │
│ Documented with GPT-6                        │
│ — directory identity and implementation map │
└──────────────────────────────────────────────┘
```

# Network SDK

## 1. Role

`sdk/net` contains the network-facing abstractions and protocol implementations in hotplace. It spans socket adapters, server/session orchestration, secure transport, and HTTP-family protocols. A connection uses the path selected by its transport and application protocol; it does not pass through every subdirectory.

| Directory | Responsibility |
|---|---|
| `basic/` | Socket abstractions and concrete transport/backend adapters |
| `server/` | Multiplexer, listener, Session, queue, and protocol-dispatch coordination |
| `tls/` | TLS, DTLS, and QUIC protocol/security state and wire processing |
| `http/` | HTTP message model, routing, authentication, version framing, HPACK/QPACK |

Cryptographic operations and key abstractions are supplied by `sdk/crypto`; common representations, parsing, and I/O facilities are supplied by `sdk/base` and `sdk/io`.

## 2. Start from an example

| Goal | Example | Main concept |
|---|---|---|
| Run a plain TCP echo server | [tcpserver2](../../test/applet/tcpserver2/README.md), then [server model](server/README.md) | Listener, event loop, Session callback, and response |
| Try TCP, UDP, TLS, or DTLS | [netclient](../../test/applet/netclient/README.md) | Stream versus datagram behavior |
| Compare OpenSSL and Trial secure sockets | [tlsserver](../../test/applet/tlsserver/README.md), then [socket layer](basic/README.md) | Backend selection versus handshake processing |
| Apply an IP allow/deny policy | [IP address and ACL](basic/ipaddr/README.md), with [TCP server](../../test/applet/tcpserver2/README.md) | Peer policy and accept control |
| Handle and route an HTTP/1.1 request | [HTTP layer](http/README.md), then [httpserver1](../../test/applet/httpserver1/README.md) | Complete request to application response |
| Try HTTP/2 | [httpserver2](../../test/applet/httpserver2/README.md), then [HTTP layer](http/README.md) | Frame and stream handling above the shared server |
| Compare TLS, DTLS, and QUIC framing | [TLS/DTLS/QUIC](tls/README.md) | Records, datagrams, packets, and frames |

The applets are integration examples, not a claim that every backend and protocol combination has identical support. HTTP/3 and QUIC components do not by themselves establish a complete HTTP/3 server request path.

## 3. Network data path

The common Network Server stream path has six distinct boundaries:

```text
socket / Multiplexer
        |
        v
network_server + network_session
        |
        v
network_wire_stream       raw socket bytes
        |
        v
Plain / TLS Adapter       wire <-> cleartext
        |
        v
network_stream            cleartext input / output
        |
        v
network_protocol          shared, stateless detector/parser
        |
        v
protocol_stream           complete logical input / typed output
        |
        v
application callback
```

The Multiplexer delivers readiness or completion events; it does not parse protocol messages. The Session owns the queues and coordinates their lifetime. The shared Protocol registry identifies the parser, while each parse operation receives the currently accumulated input.

### Queue ownership

```text
network_session
  ├─ network_wire_stream
  ├─ network_stream
  ├─ protocol_stream
  ├─ application session data
  └─ reference-counted lifetime
```

- `network_wire_stream` contains bytes at the socket side of the adapter.
- `network_stream` contains cleartext input and ordered cleartext output.
- `protocol_stream` Read Queue contains complete logical input units; its Send Queue can contain typed protocol output units.
- `network_protocol_dispatcher::write()` transfers typed output from `protocol_stream` to `network_stream`.

A transport read is not a protocol message. One message may span multiple reads, and one read may contain multiple messages. The Protocol parser reports the exact completed prefix; an incomplete suffix remains queued for the next pass.

## 4. Transport and protocol boundaries

```text
TCP + Plain
  TCP bytes -> Wire Queue -> Plain Adapter -> Network Stream -> Protocol

TCP + TLS
  TCP bytes -> Wire Queue -> TLS Adapter
                           ├─ TLS record / handshake processing
                           └─ cleartext application data
                                  -> Network Stream -> Protocol

UDP + Plain / DTLS
  UDP datagram -> listener Session -> peer-specific processing state

UDP + QUIC
  UDP datagram -> QUIC packet / frame processing
                 └─ TLS handshake bytes carried in CRYPTO frames
```

HTTP framing is above the cleartext Network Stream:

- HTTP/1.x frames textual messages over a TCP byte stream.
- HTTP/2 frames binary messages and assembles requests across streams.
- HTTP/3 frames messages on QUIC streams and uses QPACK.

These protocols may share HTTP semantic request/response objects, but they do not share one wire format.

## 5. Secure socket adapters

The application selects a `server_socket_adapter` through the relevant builder or socket scheme. OpenSSL and Trial are sibling adapters under the common socket/server abstractions.

| Adapter | Secure schemes | Protocol engine |
|---|---|---|
| `openssl_server_socket_adapter` | TLS, DTLS | OpenSSL `SSL_CTX` / `SSL` |
| `trial_server_socket_adapter` | TLS, DTLS, QUIC, QUIC2 | In-tree `tls_session` / `tls_protection` / `tls_composer` |

```text
HTTP builder or direct applet
             |
             v
       selected adapter
             |
             v
    server_socket_builder
             |
       +-----+-----+
       |           |
       v           v
    OpenSSL      Trial
       |           |
       +-----+-----+
             |
             v
       network_server
```

The adapters share a contract, not complete feature parity. OpenSSL handles TLS/DTLS; Trial additionally provides the in-tree QUIC/QUIC2 path.

## 6. Session and protocol ownership

A `network_session` owns per-connection queues and transport state. A shared `network_protocol` is registered in the server's `network_protocol_group`; it is not created or bound per Session and does not retain per-connection parser progress.

For Plain UDP, the listener Session isolates pending datagrams, cleartext stream input, and completed messages by peer generation. DTLS maintains peer-specific security state. These paths must not be reduced to the TCP accepted-socket model.

## 7. Related material

- [Socket layer](basic/README.md) — native socket and adapter abstractions.
- [Server layer](server/README.md) — listener, Multiplexer, Session, queue, and protocol dispatch.
- [Network stream and protocol](server/network-stream-and-protocol.md) — framing and queue boundaries.
- [Network Session](server/network_session.md) — per-connection ownership and lifetime.
- [TLS/DTLS/QUIC](tls/README.md) — handshake, record, datagram, and packet processing.
- [HTTP](http/README.md) — message semantics and version-specific framing.
- [HTTP protocol stack](http/http-protocol-stack.md) — HTTP framing above the Network stream.
- [TCP server](../../test/applet/tcpserver2/README.md), [TLS server](../../test/applet/tlsserver/README.md), [HTTP/1.1 server](../../test/applet/httpserver1/README.md), and [HTTP/2 server](../../test/applet/httpserver2/README.md).

## 8. Protocol references

- TLS 1.2: [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246)
- TLS 1.3: [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)
- DTLS 1.2: [RFC 6347](https://www.rfc-editor.org/rfc/rfc6347)
- DTLS 1.3: [RFC 9147](https://www.rfc-editor.org/rfc/rfc9147)
- QUIC: [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)
- TLS for QUIC: [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001)
- HTTP/1.1: [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112)
- HTTP/2: [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113)
- HTTP/3: [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114)
