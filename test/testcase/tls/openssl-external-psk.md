# OpenSSL TLS 1.3 Raw External-PSK Interoperability

## Purpose

This is a manual interoperability testcase for the TLS 1.3 raw external-PSK path exposed by OpenSSL's `s_client -psk` and `s_server -psk` options.

It is separate from:

- TLS 1.3 NewSessionTicket resumption using `-psk_session`.
- RFC 9973 type-33 certificate-with-external-PSK negotiation.
- The automated Trial-to-Trial loopback cases in `testcase_gpt_loopback_tcp_pha_ticket.cpp`.

The automated loopback group already covers ticket-backed resumption and Trial external-PSK handshakes. These CLI cases add OpenSSL interoperability in both endpoint directions.

## Identity default

OpenSSL documents `Client_identity` as the default identity for `s_client -psk_identity`, and as the expected identity for `s_server -psk_identity`. The Trial `test-netclient` and `test-tlsserver` applets also initialize their external-PSK identity to `Client_identity`.

The primary cases below intentionally omit `-psk_identity` on both endpoints. An optional explicit-identity control is included afterward.

## PSK length policy

OpenSSL's documentation uses `1a2b3c4d` as a command-line syntax example. That value is only four bytes.

Hotplace's external-PSK store and the two Trial applets currently enforce a local minimum of 16 PSK bytes. This is consistent with RFC 9257's recommendation to use at least 128 bits of entropy/length. Therefore:

- `1a2b3c4d` is a **negative policy-boundary case** for the Trial applets and must be rejected before connecting.
- The successful interoperability cases use the 16-byte value below. It preserves the OpenSSL example prefix while satisfying the Hotplace minimum.

```text
PSK_HEX=1a2b3c4d5e6f778899aabbccddeeff00
PSK_IDENTITY=Client_identity (default; do not pass -psk_identity)
CIPHER=TLS_AES_128_GCM_SHA256
```

Do not lower the 16-byte minimum merely to accept the short OpenSSL documentation example without a separate policy decision.

## Case A — OpenSSL s_client to the Trial TLS server

Start the Trial server:

```sh
./test-tlsserver -r -p 9443 -T -tls13 \
  -cs TLS_AES_128_GCM_SHA256 \
  -psk 1a2b3c4d5e6f778899aabbccddeeff00
```

In another terminal, send an application-data line with OpenSSL:

```sh
printf 'hotplace-psk-client-to-server\n' | openssl s_client \
  -connect 127.0.0.1:9443 \
  -tls1_3 \
  -ciphersuites TLS_AES_128_GCM_SHA256 \
  -psk 1a2b3c4d5e6f778899aabbccddeeff00 \
  -quiet -no_ign_eof
```

Expected observations:

1. TLS 1.3 handshake completes using the external PSK.
2. OpenSSL sends the application-data line.
3. The Trial echo server returns the same line.
4. The Trial server trace identifies the external PSK as selected, not a ticket-resumption PSK.

## Case B — Trial netclient to OpenSSL s_server

Start OpenSSL's server:

```sh
openssl s_server -accept 9444 \
  -tls1_3 -nocert -www -naccept 1 \
  -ciphersuites TLS_AES_128_GCM_SHA256 \
  -psk 1a2b3c4d5e6f778899aabbccddeeff00
```

The server's `-psk_identity` is intentionally omitted, so its expected identity is `Client_identity`.

Run the Trial client:

```sh
./test-netclient -a 127.0.0.1 -p 9444 \
  -P tls13 -T -h \
  -cs TLS_AES_128_GCM_SHA256 \
  -psk 1a2b3c4d5e6f778899aabbccddeeff00
```

Expected observations:

1. The Trial client offers the default identity `Client_identity`.
2. OpenSSL accepts the external PSK and completes TLS 1.3.
3. The client sends the HTTP request and receives the `s_server -www` response.
4. No ticket-backed resumption is involved.

## Case C — Short OpenSSL example is rejected by the Trial policy

Run either Trial applet with the four-byte OpenSSL documentation example:

```sh
./test-tlsserver -r -p 9443 -T -tls13 -psk 1a2b3c4d
./test-netclient -a 127.0.0.1 -p 9444 -P tls13 -T -psk 1a2b3c4d
```

Expected result: each applet rejects the PSK during command-line validation (before network I/O), because the decoded key is shorter than 16 bytes. The store independently enforces the same minimum.

This is an expected local-policy rejection, not an OpenSSL interoperability failure. If interoperability with this exact four-byte key is required, the 16-byte policy must be reconsidered explicitly.

## Case D — Explicit identity override control

Repeat Case A or B with a non-default identity, for example `hotplace-loopback`. Pass the same `-psk_identity hotplace-loopback` value to both peers. The handshake should succeed only when the client identity and server's expected identity agree.

## Interpretation and evidence

- `-psk` exercises raw external-PSK configuration. It is not a request to resume a previously issued NewSessionTicket.
- `-psk_session` loads a PEM-encoded `SSL_SESSION` as the TLS 1.3 PSK basis and belongs to the session/resumption interoperability path.
- These raw-`-psk` cases do not exercise RFC 9973 type 33.
- Record `openssl version -a`, the exact commands, both endpoint logs, the negotiated cipher suite, whether the peer Finished messages completed, and the application-data result.
- A command-line test procedure is not a CTest result. Report it separately from the automated `test-tls` loopback suite.

## References

- OpenSSL `s_client`: https://docs.openssl.org/3.1/man1/openssl-s_client/
- OpenSSL `s_server`: https://docs.openssl.org/3.1/man1/openssl-s_server/
- RFC 8446: TLS 1.3 PSK and binder processing.
- RFC 9257: guidance for external PSK use and key strength.
