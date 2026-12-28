## Publication

```text
hotplace source-tree documentation
Edition 2 · Revision 1108
Source base : Revision 1162
Documented with GPT-6
Documentation scope: certificate fixtures, generation and distribution
```

# Test certificates

## 1. Role

`etc/cert/` stores certificate and private-key fixtures used by hotplace tests, together with scripts for generating test material and converting certificates to DER. These are repository-managed test resources, not a production certificate store or a trust-policy recommendation.

The files serve two distinct purposes:

- `trust/trust.crt` is the trust bundle copied for the Authenticode applet.
- `root-*` and `server-*` files produced by `issue.sh` are generated test material. The script does not automatically replace `trust/trust.crt`.

## 2. Data Model

```text
cert/
├─ trust/
│  └─ trust.crt
├─ root-*.crt                    (issuer candidates for TLS testcases)
├─ root-*.key                    (fixture-generation material; not distributed)
├─ server-*.crt / server-*.key   (server credentials for TLS/QUIC and applets)
├─ server-*.der                  (DER inputs for ASN.1 testcases)
├─ issue.sh
├─ crt2der.sh
├─ help.md
└─ CMakeLists.txt
```

The `issue.sh` script accepts these algorithm families and variants:

- RSA 3072 and RSA-PSS 3072
- ECDSA P-256, P-384 and P-521 (default: P-384)
- EdDSA Ed25519 and Ed448
- ML-DSA-44, ML-DSA-65 and ML-DSA-87
- SLH-DSA-SHA2 variants 128s/128f, 192s/192f and 256s/256f

Accepted argument spellings and the `clean` option are documented in [help.md](help.md).

The fixture set may contain certificates, private keys, intermediate PEM files, extension configuration files, serial files, and DER-encoded certificate files. Which files are present depends on generated/provided inputs; a CMake glob for a file pattern does not guarantee a matching tracked file exists.

## 3. Behavior Model

### Fixture generation

`issue.sh` generates a root key and self-signed root certificate, then generates a server key and a server certificate signed by that generated root. The server certificate includes test-oriented subject alternative names `test.com`, `localhost` and `127.0.0.1`. The script also creates an encrypted server-key intermediate and writes an unencrypted `server-<type>.key` for test use.

The generated root certificate is not the same thing as the repository's `trust/trust.crt` bundle. Regenerating server fixtures does not, by itself, update the trust bundle copied to the Authenticode applet. TLS testcase startup loads the `root-*.crt` files into the TLS advisor's certificate collection as signature-usage issuer candidates. Root private keys are generation material only and are not copied into build directories.

The `clean` argument removes matching generated files in the current directory, including `root-*`, `server-*`, `*.ext`, `*.pem` and `*.srl`. Use it only when that cleanup is intended.

### DER conversion

`crt2der.sh` accepts a `.crt` input, writes a corresponding `.der` file, and prints the DER certificate for inspection. These DER files are inputs for ASN.1 testcases; conversion is a format operation, not a certificate-validation command. Run it from the certificate directory or provide an input path whose output location is understood.

### Build-time distribution

`etc/cert/CMakeLists.txt` copies:

- `trust/trust.crt` to `test/applet/authenticode/` in the build tree.
- Matching `root-*.crt` files only to `test/testcase/tls/`, where TLS chain construction uses them as issuer candidates. Root private keys (`root-*.key`) are not included in any build-directory copy set.
- Matching `server-*.crt` and `server-*.key` files to `test/testcase/quic/`, `test/testcase/tls/`, and the `dtlsserver`, `httpserver1`, `httpserver2`, and `tlsserver` applet build directories.
- Matching `server-*.der` files to `test/testcase/asn.1/` for ASN.1 testcase input.

The DER copy rule remains active independently of the TLS/QUIC credential copy rules. It copies matching files when they are present in the source fixture directory.

```text
issue.sh ──► root/server certificate fixtures
crt2der.sh ──► server-*.der ──► ASN.1 testcases
                    │
                    ▼
              CMake file-copy rules
                    │
                    ▼
              TLS / QUIC / applet build-tree consumers
```

A test that opens a certificate under its build directory generally consumes a copy of a repository fixture. Update the source fixture under `etc/cert/`, then check the copy destinations and the consumers that depend on it.

## 4. Relationships

- `test/applet/authenticode/` — consumer of the trust bundle.
- `test/applet/dtlsserver/` — DTLS server certificate/key consumer.
- `test/applet/httpserver1/` and `test/applet/httpserver2/` — HTTP server certificate/key consumers.
- `test/applet/tlsserver/` — TLS server certificate/key consumer.
- `test/testcase/tls/` and `test/testcase/quic/` — TLS/QUIC server credential fixtures; TLS also receives root issuer certificates.
- `test/testcase/asn.1/` — consumer of DER certificate test data.
- [Repository resource map](../README.md) — placement of certificate fixtures among other repository-managed resources.
