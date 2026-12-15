# HTTP Server Integration: Builder, Adapters, and Protocol Dispatch

## Source Baseline

- Source revision: 1150
- Source base : Revision 1150
- Review question: how does the HTTP server connect caller-selected socket
  backends to the common Net server, and where do HTTP/1.1, HTTP/2, and
  HTTP/3 diverge?

## 1. Architectural View

The HTTP server is an application-facing consumer of the shared Net
orchestration layer. Its builder configures listeners and receives a socket
adapter from the caller; the adapter constructs the concrete sockets; the
common `network_server` owns event/session processing.

```text
application handler
       ▲
       │ http_request / http_response
       │
   http_server
       │
       ├── HTTP/1.1 protocol
       └── HTTP/2 protocol
       │
 network_server
       │
 network_session / network_stream
       │
 server_socket_adapter
       │
       ├── OpenSSL adapter
       └── Trial adapter
       │
 concrete server_socket
       │
 TCP / TLS / DTLS / QUIC
```

This is a composition of responsibilities, not a separate HTTP transport
stack.

## 2. Adapter Selection Is Caller-Owned

`http_server_builder::set(server_socket_adapter*)` stores the adapter
provided by the caller. The builder does not automatically choose OpenSSL or
Trial.

The base `server_socket_adapter` maps a requested logical socket scheme to
a backend-specific scheme, creates the socket through
`server_socket_builder`, and retains sockets by scheme. The concrete
adapters are siblings:

| Adapter | Supported secure socket schemes in current source |
|---|---|
| OpenSSL | TLS and DTLS |
| Trial | TLS, DTLS, QUIC, and QUIC2 |

The OpenSSL adapter returns `not_supported` for QUIC/QUIC2. The Trial
adapter maps those schemes to the in-tree Trial QUIC socket. Both adapters
sit below the same Net server/socket abstractions; neither is the
`network_server` implementation itself.

## 3. Listener Construction

The builder's configuration has two distinct layers:

1. Address-family and service flags decide which listeners are requested.
2. The selected adapter and socket scheme decide which concrete transport
   implementation is created.

The current builder behavior is:

```text
IPv4 or IPv6 enabled?
        │
        ├── no → no listener startup
        │
        └── yes
             │
             ├── enable_https
             │     ├── H1 or H2 → TLS socket / service_https
             │     └── H3       → QUIC socket / service_http3
             │
             └── enable_http
                   └── TCP socket / service_http
```

The HTTP/3 listener path is nested under `enable_https`: enabling H3 alone
does not start it. When both HTTPS and H3 are enabled, the builder requests
`socket_scheme_quic`, selects `service_http3`, and uses the configured
HTTPS port. ALPN is selected as `h3` when H3 is enabled, otherwise `h2`
when H2 is enabled, otherwise `http/1.1`.

This configuration path describes endpoint creation and ALPN selection; it
does not prove that the selected HTTP protocol has a matching request
consumer.

## 4. Protocol Registration and Dispatch

`http_server::startup_server()` selects a socket according to the service:

- `service_http` → TCP socket
- `service_https` → TLS socket
- `service_http3` → QUIC socket

After opening the endpoint, the current implementation registers the HTTP/1.1
protocol unconditionally and registers HTTP/2 when `serverconf_enable_h2`
is enabled. There is no HTTP/3 `network_protocol` registration in this path.

The consume path mirrors that boundary:

```text
mux_read / mux_dgram
        │
        ▼
HTTP/1.1 protocol recognition
        │
        ├── recognized → http_request::open()
        │
        └── not recognized
                 │
                 ▼
        HTTP/2 enabled?
                 │
                 └── yes → http2_session::consume()
                               │
                               ▼
                           http_request
```

### HTTP/1.1 Expect: 100-continue

HTTP/1.1 request dispatch has a header/body boundary that is distinct from the complete-request callback boundary. When a supported `Expect: 100-continue` request has a framed but incomplete body, `http_protocol::read_stream()` reports `protocol_state_t::header`. The request is not passed to `http_request::open()` or the router at that point.

```text
HTTP/1.1 protocol recognition
          │
          ▼
HTTP framing parses request headers
          │
          ├── complete body already available
          │       └── complete request -> http_request::open()
          │
          └── Expect: 100-continue; body pending
                  │
                  ▼
             protocol_state_t::header
                  │
                  ▼
             network_stream retains raw bytes
                  │
                  ▼
             network_server sends 100 Continue
                  │
                  ▼
             client sends body
                  │
                  ▼
             complete request -> http_request::open()
                  │
                  ▼
             http_router -> application handler
```

The stream scans already-queued transport nodes before the server consumes the one-shot signal. If those nodes complete the body, no interim response is sent. The signal is not repeated across partial body reads and is reset on request completion, so a following pipelined request can request its own 100. Unsupported expectations and HTTP/1.0 use of `100-continue` report `expectation_failed`; the server sends `417 Expectation Failed`, closes the session, and bypasses application dispatch. If the interim 100 write fails, the server marks the session for closure rather than leaving the client blocked.

**Source anchors:** `sdk/net/http/http1/http_protocol.cpp`, `sdk/net/server/network_stream.cpp`, and `sdk/net/server/network_server.cpp`.

Although the source contains `http3_frame::read()` and QPACK field-section
encoding/decoding components, `http_server::consume()` does not call those
components and has no HTTP/3 request-dispatch branch. Therefore a QUIC
listener and `h3` ALPN selection do not amount to an end-to-end HTTP/3 server
path.

## 5. Configuration / Dispatch Mismatch

The public builder exposes `enable_h1(bool)`, but the current server
registration and dispatch paths do not use it as an HTTP/1.1 disable gate:

- `http_server::startup_server()` always adds the HTTP/1.1 protocol.
- `http_server::consume()` always tries HTTP/1.1 recognition before the
  optional HTTP/2 path.
- The plain HTTP listener startup is controlled by `enable_http`, not by
  `enable_h1`.

The builder does use the H1 flag when deciding whether the HTTPS/TLS listener
should be started in the absence of H2, and it uses the H2/H3 flags for ALPN
selection and H2 registration. However, those uses do not suppress the
unconditional HTTP/1.1 protocol registration. Do not describe
`enable_h1(false)` as a complete protocol-dispatch disable switch.

This is a source-backed configuration/dispatch inconsistency. This review
records the behavior; it does not change the implementation or claim a
separate issue lifecycle.

## 6. Protocol Ownership

The three HTTP versions meet the server at different points:

```text
HTTP/1.1
  request text
      ↓
  http_request::open()
      ↓
  http_router

HTTP/2
  TCP + TLS / ALPN h2
      ↓
  HTTP/2 frames
      ↓
  http2_session
      ↓
  http_request / http_router

HTTP/3
  QUIC listener / ALPN h3
      ↓
  QUIC packet and stream path
      X
  HTTP/3 frame / QPACK / request dispatch
      (not connected to http_server consume path)
```

HTTP/2's frame and stream semantics are separate from HPACK's header-block
compression. HTTP/3's frame semantics and QPACK field sections are separate
from QUIC packet and stream transport. TLS handshake bytes for QUIC are
carried in QUIC CRYPTO frames, not ordinary TLS records.

## 7. Source Anchors

- `sdk/net/http/http_server_builder.cpp`
- `sdk/net/http/http_server.cpp`
- `sdk/net/http/http_server.hpp`
- `sdk/net/basic/server_socket_adapter.cpp`
- `sdk/net/basic/openssl/openssl_server_socket_adapter.cpp`
- `sdk/net/basic/trial/trial_server_socket_adapter.cpp`
- `sdk/net/basic/server_socket_builder.cpp`
- `sdk/net/server/network_server.cpp`
- `sdk/net/http/http3/`
- `sdk/net/http/qpack/`

## 8. Review Boundary

This review follows the current source relationships at Revision 1149. It
does not claim a live HTTP/3 server exchange, a fresh interoperability run,
or a build/test result from this documentation pass. The source-tree
documentation owns the exact directory/API details; `/docs/http_server`
owns the learning sequence and conceptual boundaries.
