## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1165                    │
│ Source base : Revision 1165                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# TLS/QUIC algorithm and parameter advisor

## 1. Role

`tls_advisor` is a lookup/resource provider for TLS, DTLS and QUIC identifiers and their implementation metadata. It exposes hint structures to callers so handshake, record protection and packet code can resolve a negotiated identifier into parameters; it does not itself execute cryptographic algorithms or advance handshake state.

## 2. Data Model

### Resource records and runtime indexes

The TLS advisor follows the same broad design principle as `sdk/crypto/advisor`: static resource records are indexed into lookup maps, and callers receive metadata pointers or names rather than an executable cryptographic operation. Its domain is protocol vocabulary—TLS/DTLS versions and parameters, cipher suites, extension types/values, AEAD identifiers, QUIC packet/frame/transport-parameter identifiers, alert names, and related enums.

The main resource families are populated from `resource.cpp`, `resource_ciphersuite.cpp`, `resource_aead_parameters.cpp`, `resource_tls_parameters.cpp`, `resource_tls_extensiontype_values.cpp`, and `resource_quic.cpp`.

| Index family | Key | Result / purpose |
|---|---|---|
| Cipher-suite codes and names | IANA/OpenSSL name or 16-bit suite code | `tls_cipher_suite_t` record and suite metadata |
| TLS parameter maps | Numeric enum/code | Alert, record content type, handshake type, KDF ID, PSK mode and other names |
| Extension/compression maps | Extension or compression code/name | Protocol-field interpretation |
| AEAD map | AEAD identifier | TLS AEAD parameter record |
| QUIC maps | Parameter, frame, error or packet-type identifier | QUIC diagnostic/interpretation names |
| Version hints | TLS/DTLS version enum | Version classification and version name |
| Cross-advisor mappings | Cipher suite → crypto scheme/digest metadata | Follow-up lookup through `crypto_advisor` |

### Version hints: recognition versus negotiation eligibility

The version-hint table retains identifiers for TLS 1.0/1.1 and DTLS 1.0/1.1 so they can be recognized and described. Retaining a hint does not make the version eligible for ordinary negotiation. The `support` field is the eligibility gate used by the ClientHello supported-version builder and the protection-context selector.

| Protocol version | Mapped TLS specification | `tls_flag_support` | Ordinary negotiation |
|---|---:|---:|---|
| TLS 1.3 / TLS 1.2 | 1.3 / 1.2 | enabled | eligible |
| TLS 1.1 / TLS 1.0 | 1.1 / 1.0 | disabled | excluded |
| DTLS 1.3 / DTLS 1.2 | 1.3 / 1.2 | enabled | eligible |
| DTLS 1.1 / DTLS 1.0 | 1.1 / 1.0 | disabled | excluded |

For DTLS, `tls_version_hint_t::spec` maps the DTLS wire identifier to its corresponding TLS specification level. This lets shared selection policy compare protocol generations without relying on the numerically reversed DTLS wire-version values.

The TLS advisor's records are not the same kind of objects as the crypto advisor's `hint_cipher_t`, `hint_digest_t`, or backend `EVP_CIPHER`/`EVP_MD` handles. TLS metadata tells callers how a protocol identifier maps; `crypto_advisor` describes reusable primitives and may separately resolve a backend method. A TLS cipher-suite entry can therefore be present without proving that a provider can execute every operation associated with it.

### Intermediate data and ownership

The resource records are static metadata. The advisor's maps hold pointers to those records and are owned by the shared singleton; callers use the returned pointers as lookup results, not as objects to delete. The singleton also retains configuration such as the configured/default cipher-suite and TLS-group lists used by its selection helpers. This is different from `crypto_advisor`, whose initialization additionally probes OpenSSL methods and retains backend method handles on OpenSSL 3+.

## 3. Behavior Model

### Cipher-suite and group policy are different filters

The advisor keeps protocol metadata and local policy separate from executable crypto capability.

- Cipher-suite names/codes resolve to TLS metadata records. The configured cipher-suite allow-list is checked by test_ciphersuite(); an empty allow-list means no additional local restriction, while a non-empty list admits only listed suite codes.
- TLS group names are resolved through crypto_advisor::hintof_tls_group(). set_tls_groups() rejects unknown groups and groups without tls_flag_support. For a hybrid group, it also adds the component groups to the selected set so the group policy can recognize the underlying components.
- set_tls_group_policy() supports unrestricted, restricted, and deny_all. restricted requires a non-empty group set; test_tls_group() checks only this policy set.
- These checks are not proof that the current provider can execute the selected key exchange. The protection-context selection path separately filters by protocol version and local crypto/provider capability, including the OpenSSL-version gate for PQC groups.

```text
TLS resource registry
  ├─ cipher-suite code/name -> suite metadata
  ├─ group name -> crypto_advisor group hint
  └─ extension / alert / QUIC identifiers
                 |
                 v
tls_advisor policy
  ├─ test_ciphersuite()
  └─ test_tls_group()
                 |
                 v
protection_context::select_from()
  ├─ protocol-version eligibility
  ├─ group-policy allow/deny
  ├─ provider / build capability
  └─ PQC preference and classical fallback
                 |
                 v
negotiable groups and key shares
```

The shared advisor is a policy/metadata service, not a per-listener cryptographic context. A Trial builder that changes the TLS group policy changes the shared tls_advisor policy used by other Trial sessions as well. Do not infer per-socket isolation from the fact that a builder method supplied the setting.

ALPN uses the same shared-policy boundary. `enable_alpn()` replaces the advisor's encoded protocol-name list and accepts one non-empty identifier of 1–255 bytes; `negotiate_alpn()` parses the peer's length-prefixed `ProtocolNameList` and compares each complete opaque identifier. Zero-length or truncated entries return `bad_format` to the extension layer, which maps the malformed ClientHello offer to fatal `decode_error`. It does not search for the configured identifier as a substring of the serialized list; only an exact offered entry can be selected and scheduled in the server response. The policy is process-wide for Trial TLS sessions; the API is explicitly not thread-safe, so configure it before accepting handshakes and do not mutate it concurrently with negotiation. A strict server receiving a ClientHello ALPN extension fails when the local list is empty or no exact protocol entry matches. `session_conf_no_strict_alpn` suppresses only that no-match failure for an explicitly opted-in session; a common protocol is still selected. PCAP replay is also exempt from live strict rejection. If the ClientHello omits ALPN, this extension parser is not invoked and an empty local list alone does not reject the handshake.

### TLS 1.3 server signing identity and certificate chain

For TLS 1.3 server authentication, select_tls13_server_signature_identity() walks the peer's ClientHello signature_algorithms list in offered order and selects a compatible private key. The matching server leaf is restricted to the server-certificate public-key registration. Other session-associated and advisor-registered certificates can supply issuer certificates for the chain.

```text
ClientHello.signature_algorithms (peer order)
                    |
                    v
        compatible server private key
                    |
                    v
       matching registered server leaf
                    |
                    v
     collect issuer candidates (local + global)
                    |
                    v
       verify issuer signatures and order path
                    |
                    v
  apply signature_algorithms_cert / fallback policy
                    |
                    v
       tls_session pins key + leaf + chain
              |                    |
              v                    v
        Certificate          CertificateVerify
        ordered chain         same leaf key/scheme
```

The chain builder matches an issuer name to candidate subject names, then verifies the child certificate signature with the candidate issuer public key. It rejects a missing issuer, multiple distinct issuer certificates that both verify, and a cycle. A certificate is considered self-signed only when issuer and subject names match and its signature verifies with its own public key. A verified self-signed trust root is not sent in the TLS 1.3 Certificate list; a self-signed leaf remains the single leaf entry.

Certificate signature schemes are identified from the certificate's signature metadata and the actual issuer key type/identifier. The certificate-specific offer is checked independently of the CertificateVerify offer; when signature_algorithms_cert is absent, the protection context uses the RFC-defined fallback to signature_algorithms. TLS 1.3 RSA PKCS#1 v1.5 remains eligible for certificate signatures while SHA-1 is rejected. Full X.509 path validation, trust-anchor policy, revocation, and application identity checks remain separate responsibilities.

The advisor performs candidate selection; the Session owns the pinned identity and ordered chain for that handshake. Certificate and CertificateVerify therefore use the same leaf/key/scheme tuple. TLS 1.2 server identity selection remains a separate path.

### Hybrid groups and component metadata

A hybrid group is represented as a group hint plus its component group hints. The advisor's allow-list expansion includes both components when a hybrid name is selected, but the negotiated group remains the hybrid group identifier. The components are not advertised as a replacement for the hybrid identifier; they describe the key-exchange construction and help the capability/policy filters validate its parts.

### Initialize the shared advisor

~~~text
tls_advisor::get_instance()
  -> check _load
  -> lock + recheck _load
  -> load_resource()
       ├─ load TLS parameter tables
       ├─ load extension/compression tables
       ├─ load QUIC tables
       ├─ load AEAD parameter tables
       ├─ load TLS/DTLS version hints and other resources
       ├─ configure default cipher suites
       └─ configure default TLS groups
  -> _load = true
  -> return shared singleton
~~~

The double check prevents concurrent first-use calls from populating the maps at the same time. Unlike `crypto_advisor::build()`, TLS advisor initialization primarily indexes protocol metadata and establishes defaults; it does not itself fetch the full set of OpenSSL cipher/digest implementations.

### Resolve a protocol identifier

1. A parser, handshake path, protection setup, or QUIC component obtains an identifier from the wire representation or local configuration.
2. It calls the matching `tls_advisor` lookup, such as `hintof_cipher_suite(code)`, a version/name conversion, an extension lookup, or a QUIC parameter/frame name lookup.
3. The advisor searches the corresponding map and returns a pointer/name or a no-match result. Lookup does not mutate handshake state.
4. When a cipher-suite lookup must be connected to a primitive, the TLS advisor follows the suite record's crypto scheme/digest mapping into `crypto_advisor`. That second lookup provides primitive metadata; an executable backend handle, where needed, must still be resolved and checked separately.
5. The caller uses the metadata to interpret a field, make a negotiation decision, or configure protection. The advisor does not select the handshake stage, update the transcript, derive traffic keys, or perform encryption.

### The two-advisor path

~~~text
wire/configuration cipher-suite ID
  -> tls_advisor
  -> tls_cipher_suite_t
       ├─ protocol properties / version classification
       ├─ crypto scheme
       └─ hash/MAC mapping
             -> crypto_advisor
                  ├─ hint_cipher_t / hint_digest_t
                  └─ optional EVP method lookup
  -> caller validates availability and policy
  -> tls_protection / crypto operation
~~~

A successful TLS metadata lookup means that the identifier is recognized by the resource tables. It does not prove backend availability, policy suitability, successful negotiation, or end-to-end support. Likewise, a successful crypto metadata lookup is not itself an encryption/signature operation.

### Real-code example: metadata lookup versus negotiated state

The TLS server applet (`test/applet/tlsserver/run_server.cpp`) builds a socket scheme from selected TLS versions and backend, then enters the session/handshake path. `tls_advisor` supplies protocol metadata and defaults used by that path; it does not perform the handshake or prove that a peer negotiated a given suite.

```text
server options -> socket scheme / builder
  -> TLS session and handshake
  -> advisor lookups for suite, group, extension, and parameters
  -> negotiated/session state updated by protocol logic
```

Use `test/testcase/tls/testcase_tls12_aead.cpp` for a focused example of a selected cipher-suite identifier feeding TLS protection setup. Keep metadata availability distinct from backend support and actual negotiation success.

## 4. Relationships
- `tls_advisor.cpp`, `tls_advisor_aead_parameters.cpp`, `tls_advisor_quic.cpp`.
- `tls_advisor_tls_extensiontype_values.cpp`, `tls_advisor_tls_parameters.cpp`.
- `resource.cpp`, `resource_aead_parameters.cpp`, `resource_ciphersuite.cpp`, `resource_quic.cpp`, `resource_tls_extensiontype_values.cpp`, `resource_tls_parameters.cpp`.
- `sdk/crypto/advisor/` — primitive, key, curve, signature and algorithm metadata.
- [TLS protection](../protection/README.md) — consumes negotiated parameters for key schedule and protection.
- [TLS session support](../session/README.md) — handshake/session state.
- [QUIC](../quic/README.md) — QUIC packet/frame and session integration.
- [TLS overview](../README.md).

## 5. References
- [IANA TLS Parameters Registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) — TLS parameter identifiers and assignments.
- [IANA QUIC registry](https://www.iana.org/assignments/quic/quic.xhtml) — QUIC transport parameters, frames, packet types, and error codes.
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) — TLS 1.3 protocol identifiers and handshake/protection context.
- [RFC 9000 — QUIC](https://www.rfc-editor.org/rfc/rfc9000) — QUIC packet, frame, and transport-parameter context.
