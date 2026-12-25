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
# Socket Model

## 1. Role

The basic network socket layer separates the common socket contract from concrete transport and security implementations.

## 2. Data Model

### Common socket state and contracts

```text
basic_socket
├── client_socket
│   ├── naive TCP/UDP clients
│   ├── OpenSSL TLS/DTLS clients
│   └── trial clients
└── server_socket
    ├── naive TCP/UDP servers
    ├── OpenSSL TLS/DTLS servers
    └── trial servers
```

`basic_socket` exposes shared TLS capability, native socket type (`SOCK_STREAM` / `SOCK_DGRAM`), reference-counted object lifetime and `socket_scheme_t` transport/security/backend/role bits.

`client_socket` defines client-side connect/open/read/send/receive/close contracts. `server_socket` defines listener setup, listen/accept and server-side I/O. The exact native handle and secure-context state belongs to each concrete backend, not to a universal protocol-session object.

### Scheme model

The implementation uses combinations such as:

```text
TCP + CLIENT
UDP + SERVER
TLS + OPENSSL + CLIENT
DTLS + OPENSSL + SERVER
TLS + TRIAL + CLIENT
```

This scheme information is useful to higher layers when they need to distinguish transport, security backend, and endpoint role.

## 3. Behavior Model

### 3.1 Common operation path

```text
caller selects scheme / configures endpoint
                 |
                 v
     concrete client_socket or server_socket
                 |
                 v
          open / connect / listen
                 |
                 v
     native stream or datagram operations
                 |
                 v
     close / backend-specific cleanup
```

The common API hides the concrete implementation, not transport semantics. Connected stream operations read/write an ordered byte stream; datagram operations preserve message boundaries and may require an explicit peer address. Callers must use operations supported by the selected concrete socket.

For server-side streams, the common socket contract also separates cleartext processing from native socket progress:

```text
Inbound TCP bytes
      |
      v
network_wire_stream Read Queue
      |
      v
server_socket::transfer_wire_read()
      |
      +-- Plain: enqueue unchanged bytes
      |
      +-- TLS: read_wire() -> Adapter -> read_cleartext()
      |                              |
      +------------------------------+
                     |
                     v
          network_stream Read Queue

Application bytes
      |
      v
server_socket::prepare_send()
      |
      +-- Plain: queue bytes unchanged
      +-- TLS: Adapter creates ciphertext
                     |
                     v
          network_wire_stream Send Queue
                     |
                     v
          flush_send() / native Send
```

The Wire Queue holds socket-side bytes; the Network Stream holds cleartext. A TLS read may produce no application bytes when a batch contains only handshake/control records or an incomplete record. Stream Send preparation can enqueue data without performing socket I/O; the Network Server drives the queued send and its partial-send continuation. UDP/DTLS datagrams retain their separate peer-address and message-boundary path.

### 3.2 Resource lifetime

The native socket and any TLS/DTLS backend context have lifetimes that must be respected by the wrapper's open/close path. Reference counting allows higher-level code to retain a socket object across callbacks or session handling, but it does not imply that an already-closed native handle remains usable.

### 3.3 Backend distinction

`naive/` implements direct TCP/UDP operations, `openssl/` integrates secure socket operations with OpenSSL, and `trial/` is an experimental composition area. Capability claims belong to the concrete backend and build configuration, not the shared interface alone.

### 3.4 Adapter selection is a seam inside Net, not the whole Net implementation

The adapter is the backend-selection boundary for secure server sockets. It does not replace the common socket contracts, the builder, or the network-server lifecycle. The same Net path can select OpenSSL or Trial; Trial is one adapter implementation, not the definition of the entire Net layer.

~~~text
application / server configuration
        |
        v
server_socket_builder
        |
        | backend marker + requested scheme
        v
server_socket_adapter contract
        |
        +-----------------------------+
        |                             |
        v                             v
openssl_server_socket_adapter   trial_server_socket_adapter
        |                             |
        v                             v
OpenSSL TLS / DTLS socket        Trial TLS / DTLS / QUIC socket
        |                             |
        +--------------+--------------+
                       |
                       v
             concrete server_socket
                       |
                       v
                network_server
          listener / accept / events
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
network_stream -> shared network_protocol -> protocol_stream
~~~

The adapter validates and maps the requested scheme and exposes the selected concrete socket. network_server remains responsible for listener and event orchestration, while the selected backend owns its transport/security implementation. A shared adapter contract does not imply equal protocol coverage: OpenSSL currently selects TLS/DTLS, while Trial also exposes QUIC/QUIC2 paths.

## 4. Relationships
- `basic_socket.hpp/.cpp`
- `client_socket.hpp/.cpp`
- `server_socket.hpp/.cpp`
- `server_socket_adapter.hpp/.cpp`
- `server_socket_builder.hpp/.cpp`
- [Network basic testcases](../../../test/testcase/net/basic/README.md)
- [Basic socket overview](README.md)
- [Naive socket wrappers](naive/README.md)
- [OpenSSL socket adapter](openssl/openssl-socket-adapter.md)
- [Trial socket composition](trial/trial-socket-composer.md)
- [Network server](../server/README.md)
### Boundary with higher layers

```text
HTTP / application protocol
          ↓
server session and/or secure transport
          ↓
sdk/net/basic socket abstraction
          ↓
OS socket API
```

- `sdk/net/server/` builds session and event-processing behavior above sockets.
- `sdk/net/tls/` implements TLS/DTLS/QUIC-specific processing and may use secure socket backends.
- `sdk/net/http/` consumes the appropriate transport/session path for HTTP protocol processing.

The diagram is a responsibility stack, not a required call sequence for every application.

## 5. References
No external references are currently listed.