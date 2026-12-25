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
# Naive TCP/UDP socket wrappers

## 1. Role

This directory contains direct TCP/UDP client and server socket implementations behind the common `client_socket` and `server_socket` contracts. “Naive” means that these classes provide the transport socket operations without adding TLS/DTLS state or the trial prosumer/composer machinery.

## 2. Data Model

```text
client_socket                    server_socket
  ├─ naive_tcp_client_socket       ├─ naive_tcp_server_socket
  └─ naive_udp_client_socket       └─ naive_udp_server_socket
```

The model distinguishes stream endpoints from datagram endpoints. TCP's ordered byte stream and UDP's message boundaries are transport semantics; neither is an application-protocol session model.

## 3. Behavior Model

### 3.1 TCP server accept and session hand-off

```text
network_server configures listener
             |
             v
naive_tcp_server_socket
             |
         listen()
             |
             v
multiplexer reports accept readiness
             |
             v
accept() -> connected socket + peer address
             |
             v
network_server attaches socket to session/stream
             |
             v
network_stream -> protocol consumer
```

`naive_tcp_server_socket` performs native listener/accept/read/write operations. `network_server` coordinates event registration, accepted-socket lifecycle, sessions, buffering and protocol dispatch. The socket wrapper does not decide which HTTP or other application protocol consumes the bytes.

### 3.2 UDP datagram path

UDP has no TCP-style accept step and does not create one connected stream socket per peer. The server reacts to socket readiness, receives a datagram with its peer-address context, and sends datagrams according to the selected API. Any peer/session association is a higher-level caller/server decision; do not infer a TCP session lifecycle from the UDP wrapper.

The listener context owns the UDP socket; peer-specific datagram contexts borrow that descriptor. On Linux, `recvfrom()` is nonblocking even after epoll readiness because another Producer may consume the datagram first. An `EAGAIN` / `EWOULDBLOCK` result means there is no datagram to dispatch for that readiness notification. A successful receive of zero bytes is still a valid zero-length UDP datagram, not a disconnect.

```text
UDP listener / shared descriptor
              |
              v
       epoll readiness
              |
              v
     nonblocking recvfrom()
          /          \
   datagram         EAGAIN
      |               |
      v               v
peer address +    no work to dispatch
payload (possibly
zero length)
```

### Real-code example: plain TCP listener and accepted stream

`test/applet/tcpserver2/run_server.cpp` is the practical caller. It creates `naive_tcp_server_socket`, passes it to `network_server.open()`, then receives connection/read/disconnect events through `consumer_routine`. The callback echoes bytes, while the socket wrapper handles native TCP operations and the server owns event/session orchestration.

```text
naive_tcp_server_socket -> listen/accept/read/write
  -> network_server + multiplexer
  -> network_session / network_stream
  -> consumer_routine(mux_read) -> echo
```

Compare with `test/applet/tlsserver/run_server.cpp`: the higher-level server flow is similar, but the selected socket backend adds secure-session processing below the application callback.

## 4. Relationships
- `naive_tcp_client_socket.hpp/.cpp`, `naive_tcp_server_socket.hpp/.cpp`
- `naive_udp_client_socket.hpp/.cpp`, `naive_udp_server_socket.hpp/.cpp`
- [Common socket model](../socket-model.md) — common client/server contract.
- [Basic socket overview](../README.md) — backend families and scheme distinctions.
- [Network server](../../server/README.md) — accept/event/session orchestration above the socket implementation.
- [Trial socket composer](../trial/trial-socket-composer.md) — contrast with the experimental prosumer/handshake path.
- `../../../../test/testcase/net/basic/` — basic network socket testcase sources.

## 5. References
No external references are currently listed.
