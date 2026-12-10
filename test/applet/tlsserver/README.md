## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1106                    │
│ Source base : Revision 1146                  │
│ Documented with GPT-6                        │
│ Documentation scope: runnable server applet  │
└──────────────────────────────────────────────┘
```

# TLS server applet

## 1. Role

`tlsserver` is a configurable TLS echo server used to exercise the hotplace network-server and secure-socket paths. It supports TLS 1.2 and TLS 1.3 selection, the OpenSSL-backed socket path and the trial adapter, and selectable certificate/key-agreement settings. It is an integration endpoint for clients such as `openssl s_client` and hotplace's `netclient`, not a complete TLS conformance test.

## 2. Integration Model

### Event and data flow

```text
command-line configuration
          │
          ├── TLS version allowance
          ├── OpenSSL or trial adapter
          └── certificate / cipher configuration
          │
          ▼
network_server + TLS server_socket
          │
          ▼
consumer_routine
  connect → log event
  read    → log bytes → session.send(bytes)
  close   → log disconnect
```

The consumer callback is an echo path: on `mux_read`, it sends received bytes back through the current `network_session`. The handshake, record protection, and transport are supplied by the selected secure-socket/session implementation rather than implemented by the echo callback.

### Relevant options

- `-r` starts the server; `-p` selects its port (default 9000).
- `-tls12` and `-tls13` allow the corresponding protocol versions.
- `-T` selects the trial adapter.
- `-k` enables key logging for diagnostic analysis.
- `-cs` selects a cipher suite and `-group` selects a supported group where the implementation path permits it.
- `-cert` selects a certificate family such as RSA, ECDSA, or ML-DSA.

The available combinations depend on the selected backend, certificate material, and build configuration.

### Lifecycle and execution

The server creates a `network_server`, configures a TLS server socket with the selected protocol flags, then enters the server event loop. The callback receives the `network_session` and byte buffer for the event; read data is echoed using `session->send`. A successful socket connection alone is not proof that a TLS handshake or application-data exchange completed, so inspect the client transcript and returned bytes when diagnosing a scenario.

Run a TLS 1.3 trial server:

```sh
./test-tlsserver.exe -r -k -T --trace -tls13
```

Then connect with OpenSSL using a selected ML-KEM group:

```sh
openssl s_client -connect localhost:9000 -state -msg -trace -debug \
  -keylogfile sslkeylog -tls1_3 -groups MLKEM512:MLKEM768:MLKEM1024
```

The server echoes application data after the secure session is established. The OpenSSL transcript can be used to inspect negotiation and handshake progress; success for one group list does not prove every hybrid group or certificate combination works.

Stop the server using the applet's `.run` marker mechanism:

```sh
rm .run
```

Use the executable name produced by the active build on the target platform. The applet includes source-level examples for TLS 1.2/1.3 and hybrid post-quantum key agreement. These examples depend on the selected crypto backend and client-tool version; a command documents a scenario, not that every option was rerun for the current revision.

### Implementation entry points

- `run_server.cpp` — TLS socket setup, server event callback, and echo path.
- `sample.cpp`, `sample.hpp` — options and shared applet initialization.
- `CMakeLists.txt` — applet build target.
- `pcap/` — retained TLS/HTTP diagnostic captures.

## 3. Interoperability

### External-peer direction and adapter selection

The external-client direction is Hotplace `tlsserver` with OpenSSL `s_client`. The server applet selects one of two sibling TLS adapters over the common `network_server` path: OpenSSL by default, or Trial with `-T`.

| Hotplace server command | Server adapter | External peer |
|---|---|---|
| `./test-tlsserver.exe -r -p 9443 -tls12` | OpenSSL (default; omit `-T`) | OpenSSL `s_client -tls1_2` |
| `./test-tlsserver.exe -r -p 9443 -T -tls12` | Trial | OpenSSL `s_client -tls1_2` |
| `./test-tlsserver.exe -r -p 9443 -tls13` | OpenSSL (default; omit `-T`) | OpenSSL `s_client -tls1_3` |
| `./test-tlsserver.exe -r -p 9443 -T -tls13` | Trial | OpenSSL `s_client -tls1_3` |

The user has confirmed successful TLS 1.2 and TLS 1.3 `tlsserver` ↔ `openssl s_client` runs with both server adapters. These are manual interoperability results, not CTest results. The retained PCAP/transcript remains narrower: it records a Trial-server TLS 1.3 exchange using `X25519MLKEM768`; it is not a capture of all four matrix cells.

A representative peer command is:

```sh
openssl s_client -connect 127.0.0.1:9443 -tls1_3 -state -msg
```

For TLS 1.2, use `-tls1_2` on the peer and `-tls12` on the server. Add `-T` only when selecting the Trial server adapter. The server echoes application data after the secure session is established.

### Raw external-PSK interoperability (Trial server)

Raw OpenSSL `-psk` interoperability is a separate TLS 1.3 scenario and uses the Trial server path. The applet validates that `-T` and `-tls13` are selected and that the decoded PSK is at least 16 bytes. When no identity is specified, the shared default is `Client_identity`; the primary OpenSSL command intentionally omits `-psk_identity`.

The user confirmed normal communication for these three OpenSSL `s_client -psk` configurations against `tlsserver`, with the server's `-cs` and `-cert` options omitted:

| Client offer | Observed path |
|---|---|
| Mixed `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256` | External-PSK interoperability completed |
| `TLS_AES_256_GCM_SHA384` only | PSK was declined and the server's default ECDSA certificate-authenticated fallback completed |
| `TLS_AES_128_GCM_SHA256` only | Matching external-PSK path completed |

These results are ordinary external-PSK interoperability. They do not demonstrate TLS 1.3 ticket resumption via `-psk_session`, nor RFC 9973 type-33 certificate-with-external-PSK interoperability. The 16-byte minimum remains a Hotplace applet/store policy; the four-byte OpenSSL documentation example is expected to be rejected locally.

For the full commands, identity behavior, negative length boundary, and evidence-recording guidance, see [OpenSSL raw external-PSK interoperability](../../testcase/tls/openssl-external-psk.md).

### Evidence boundaries

The reverse external-peer direction is documented by [`netclient` against OpenSSL `s_server`](../netclient/README.md#3-interoperability). Do not use the in-process `tlsserver ↔ netclient` pair as a substitute for either external-peer direction: it is a separate Hotplace-to-Hotplace integration scenario.

The user-reported results above are manual runtime confirmations. No interoperability command, build, or test suite was run as part of this documentation edit. Results are specific to the recorded protocol, adapter, peer, and configuration; they do not establish every TLS version, group, certificate, adapter, or OpenSSL build.

The retained `pcap/` material includes an OpenSSL client transcript for a TLS 1.3 exchange using `X25519MLKEM768`, along with diagnostic key-log material and server-side trace notes. See the [capture index](pcap/README.md) and the client/server trace files. Key-log output contains traffic-secret material; use it only for controlled debugging and protect the resulting file.

## 4. Relationships

- [TLS/DTLS/QUIC implementation](../../../sdk/net/tls/README.md) — protocol and session implementation.
- [Network server](../../../sdk/net/server/README.md) — event loop and session lifecycle.
- [Network client applet](../netclient/README.md) — matching client-side protocol options.
- [OpenSSL raw external-PSK interoperability](../../testcase/tls/openssl-external-psk.md) — OpenSSL `s_client` / `s_server` loopback cases and identity defaults.
- [HTTP/1.1 server](../httpserver1/README.md) and [HTTP/2 server](../httpserver2/README.md) — application-protocol examples layered over secure transport.

## 5. References

## 6. Developer Notes

The original maintainer notes include TLS 1.3 ML-KEM, ECDHE-ML-KEM, and ML-DSA draft-era experiments. Keep exact draft labels and tool commands as historical records; do not silently reinterpret them as statements of final-standard conformance. Revalidate the scenario against the source revision and external client version before publishing a current compatibility claim.
