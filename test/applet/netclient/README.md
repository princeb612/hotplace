## Publication

```text
hotplace source tree
Edition 1 · Revision 1106
Source base : Revision 1146
Documented with GPT-6
Scope: runnable network client applet
```

# Network client applet

## 1. Role

`netclient` is a configurable client applet for exercising hotplace's TCP, UDP, TLS, and DTLS socket paths against matching server applets. It is an interactive integration tool rather than a self-contained unit test: results depend on a reachable server, selected protocol, backend, certificate configuration, and command-line options.

The source maps the `-P` option to TCP, UDP, TLS, TLS 1.2-only, TLS 1.3-only, DTLS, or QUIC modes. The `quic` value is parsed and dispatched to `quic_client()`, but the current `quic_client()` body contains only TODO comments for the QUIC composer and trial client/server sockets; it does not create a QUIC connection, send packets, or perform an HTTP/3 exchange. Treat `-P quic` as a reserved/incomplete option, not a working client mode. The documented peer matrix therefore focuses on TCP/UDP/TLS/DTLS and HTTP integration.

## 2. Integration Model

### Option and implementation paths

- `-P tcp` / `-P udp` — select the plain transport path.
- `-P tls` — select TLS with allowed versions controlled by flags.
- `-P tls12` / `-P tls13` — select TLS and set the corresponding version allowance.
- `-P dtls` — select the DTLS path.
- `-T` — select the Trial socket implementation for TCP/UDP and the Trial TLS/DTLS path where applicable. For TLS, omitting `-T` selects `openssl_tls_client_socket`; adding it selects `trial_tls_client_socket`.
- `-a` / `-p` — target address and port; defaults in command-line setup are `127.0.0.1:9000`.
- `-m` — override the message sent by the client; `-h` selects a basic HTTP/1.1 GET request.
- `-c`, `-b`, `-wto` — configure request count, receive buffer size, and wait timeout.

The implementation separates transport-specific operations:

```text
command-line options
        │
        ▼
protocol selector (-P)
        │
        ├── TCP  ── connect / send / read / more
        ├── UDP  ── open / sendto / recvfrom
        ├── TLS  ── secure connect / send / read / more
        └── DTLS ── datagram-oriented secure path
        │
        ▼
log response, close socket, release client
```

For TCP/TLS, a response may span multiple reads: the client appends the first `read` result and continues with `more` while the status is `errorcode_t::more_data`. UDP uses one `recvfrom` operation per request iteration, consistent with datagram boundaries. These are different I/O models, not merely different protocol names.

### Resource and response handling

Each client path creates the selected socket implementation, applies the configured wait timeout, opens or connects to the target, performs up to the configured request count, and closes/releases the client in its cleanup path. TLS uses an OpenSSL context and secure client socket; trial selection is a separate implementation path. Successful connection and successful application exchange are distinct outcomes, so interpret the logged/testcase status together with response output.

The applet prints received response data for interactive diagnosis. It is not a general HTTP conformance client and does not assert that every returned body matches a full HTTP specification. Use dedicated HTTP testcase and server applets when validating protocol framing or browser interoperability.

### Example commands

Start a matching server first. For example, for a TLS 1.3 client against a local TLS server:

```sh
./test-tlsserver.exe -r -k --trace -tls13 &
./test-netclient -P tls13 -k --trace
```

For an HTTP/1.1 request path, start `httpserver1` and use:

```sh
./test-netclient -P tls13 -h -k --trace
```

The exact executable suffix and command shell depend on the build environment. These commands document the intended integration sequence; they were not executed as part of this documentation update.

### Implementation entry points

- `sample.cpp` — command-line parsing, protocol selection, and applet setup.
- `test_netclient.cpp` — transport-specific connect/send/read/receive paths.
- `sample.hpp` — option and shared applet declarations.
- [OpenSSL raw external-PSK interoperability](../../testcase/tls/openssl-external-psk.md) — Trial client against OpenSSL `s_server`, including the default PSK identity.
- `CMakeLists.txt` — target definition through `maketest`.

## 3. Interoperability

### External-peer direction and adapter selection

The external-server direction is Hotplace `netclient` with OpenSSL `s_server`. For TLS, the client applet selects the OpenSSL adapter by default; adding `-T` selects the Trial adapter.

| Hotplace client command | Client adapter | External peer |
|---|---|---|
| `./test-netclient -a 127.0.0.1 -p 9444 -P tls13` | OpenSSL (default; omit `-T`) | OpenSSL `s_server` |
| `./test-netclient -a 127.0.0.1 -p 9444 -P tls13 -T` | Trial | OpenSSL `s_server` |

For a certificate-authenticated OpenSSL server, start the peer with a certificate:

```sh
openssl s_server -accept 9444 -cert server.crt -key server.key -tls1_3 -www -naccept 1
```

Then run either client command from the matrix. These commands describe the two adapter paths; the retained user-confirmed run record below is specifically for the Trial external-PSK path, not a claim that both matrix cells were rerun.

### Confirmed Trial external-PSK exchange

The user confirmed a TLS 1.3 application-data exchange from Trial `netclient` to OpenSSL `s_server` using a 16-byte PSK and the explicit identity `loopback`. The exchanged application data included `hello`. The peer configuration used the same PSK and identity on both sides.

This runtime record is distinct from the default-identity procedure in [OpenSSL raw external-PSK interoperability](../../testcase/tls/openssl-external-psk.md): do not rewrite the confirmed `loopback` identity as `Client_identity`, and do not treat a documented default-identity command as proof that the default-identity variant was run.

The Trial applet's external-PSK options are intentionally restricted by source validation: use `-P tls13`, `-T`, and a decoded PSK of at least 16 bytes. The PSK identity defaults to `Client_identity` when omitted; the confirmed runtime case used the explicit `loopback` identity. See the linked manual testcase for the shared 16-byte example key, full command procedure, short-key rejection, and OpenSSL identity semantics.

### Remaining matrix evidence

A matching retained runtime record for the default/OpenSSL `netclient` → OpenSSL `s_server` cell was not found during this review. The source path exists and is selected by omitting `-T`, but source availability and a runnable command are not evidence of a completed interoperability run. Keep this cell **not yet confirmed** until its exact command, OpenSSL version, peer result, and application-data exchange are recorded.

The reverse direction is documented by [`tlsserver` against OpenSSL `s_client`](../tlsserver/README.md#3-interoperability). The in-process `tlsserver ↔ netclient` pair is a separate Hotplace-to-Hotplace integration test and must not be presented as an external interoperability result.

The applet also expects compatible local peers for TCP/UDP/TLS/DTLS: `tcpserver1`, `tcpserver2`, `udpserver1`, `udpserver2`, `tlsserver`, and `dtlsserver`; HTTP scenarios use `httpserver1` or `httpserver2` with a client configuration appropriate to the protocol. TLS/DTLS results also depend on certificate material, protocol version, and crypto backend.

The original maintainer notes contain a historical integration matrix. It is retained below as context, not as a current verification result for Revision 1105; the source revision, compiler, backend version, and peer configuration were not recorded with the table.

| Client implementation | MinGW | Linux | TLS 1.3 | TLS 1.2 |
|---|---|---|---|---|
| `naive_tcp_client_socket` | PASS | PASS | N/A | N/A |
| `naive_udp_client_socket` | PASS | PASS | N/A | N/A |
| `trial_tcp_client_socket` | PASS | PASS | N/A | N/A |
| `trial_udp_client_socket` | PASS | PASS | N/A | N/A |
| `openssl_tls_client_socket` | PASS | PASS | PASS | PASS |
| `openssl_dtls_client_socket` | PASS | PASS | N/A | PASS |
| `trial_tls_client_socket` | PASS | PASS | PASS | PASS |
| `trial_dtls_client_socket` | PASS | PASS | — | PASS |

A listed peer or historical PASS label is not proof that the current working tree was rerun. Manual interoperability evidence must remain separate from CTest results.

## 4. Relationships

- [Network SDK](../../../sdk/net/README.md) — socket, server, TLS/DTLS, and HTTP layers.
- [Basic network sockets](../../../sdk/net/basic/README.md) — naive and trial socket implementations.
- [TLS/DTLS/QUIC](../../../sdk/net/tls/README.md) — secure transport and session behavior.
- [TCP server via multiplexer](../tcpserver1/README.md) and [TCP server via network_server](../tcpserver2/README.md).
- [UDP server via multiplexer](../udpserver1/README.md) and [UDP server via network_server](../udpserver2/README.md).
- [TLS server](../tlsserver/README.md), [DTLS server](../dtlsserver/README.md), [HTTP/1.1 server](../httpserver1/README.md), and [HTTP/2 server](../httpserver2/README.md).

## 5. References

## 6. Developer Notes

The historical integration matrix is intentionally retained for maintainer context. Its status labels should not be treated as a current test report without matching execution details.
