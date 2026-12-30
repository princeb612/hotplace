# Crypto Advisor, TLS Advisor, and Backend Identity

## Review thesis

**The advisor architecture separates cryptographic identity from protocol identity and backend representation, so that TLS/QUIC vocabulary, cryptographic meaning, and OpenSSL mappings remain related without becoming one dictionary or one implementation layer.**

## Review scope

This review describes the relationship between `sdk/crypto/advisor`, `sdk/net/tls/advisor`, and the OpenSSL-facing crypto layer as they exist in Revision 1149.

> Source base : Revision 1149

The important distinction is that these are **two related vocabulary/metadata layers**, not a single generic dictionary:

- `crypto_advisor` describes cryptographic identities, algorithms, parameters, aliases, and backend mappings.
- `tls_advisor` describes protocol identifiers used by TLS, DTLS, and QUIC.
- OpenSSL is a backend representation used by the crypto implementation and by the advisor mapping layer; it is not the conceptual owner of either vocabulary.

## Historical review context

The initial architecture review established the relationship model at revision 1097. That earlier pass is retained here as review history; the current document-wide assessment is based on Revision 1149.

## 1. Two advisor domains

A useful high-level model is:

```text
                         protocol / crypto identifiers
                                      │
                    ┌─────────────────┴─────────────────┐
                    │                                   │
                    ▼                                   ▼
             crypto_advisor                         tls_advisor
                    │                                   │
        ┌───────────┼───────────┐          ┌────────────┼────────────┐
        │           │           │          │            │            │
      digest       key        curve     cipher suite   group      extension
        │           │           │          │            │            │
        └───────────┴───────────┴──────────┴────────────┴────────────┘
                                      │
                                      ▼
                              crypto implementation
                                      │
                                      ▼
                                OpenSSL / EVP
```

The diagram is intentionally symmetric. `tls_advisor` is not merely a second lookup stage underneath `crypto_advisor`; each advisor owns a different identifier namespace.

## 2. `crypto_advisor`: cryptographic identity

The source directory contains a family of domain-specific lookup components:

```text
sdk/crypto/advisor/
├── crypto_advisor_crypt
├── crypto_advisor_curve
├── crypto_advisor_digest
├── crypto_advisor_encoding
├── crypto_advisor_integration
├── crypto_advisor_jose
├── crypto_advisor_key
├── crypto_advisor_sign
└── crypto_advisor_tls
```

The corresponding `resource_*.cpp` files provide static algorithm and parameter knowledge.

Conceptually:

```text
crypto identity
      │
      ├── algorithm / mode
      ├── digest
      ├── curve
      ├── key type
      ├── signature / signature scheme
      ├── encoding
      ├── JOSE / COSE identifier
      └── TLS-related crypto metadata
```

The important architectural property is separation from the primitive implementation:

```text
sdk/crypto/advisor
        │
        │ identity / metadata / mapping
        ▼
   sdk/crypto/basic
        │
        │ actual cryptographic operation
        ▼
 cipher / digest / key / signature
```

This allows protocol code to ask *what an identifier means* without embedding the entire mapping table in each protocol implementation.

## 3. OpenSSL is a backend mapping boundary

`crypto_advisor` also contains OpenSSL-specific knowledge. Typical mappings include:

```text
hotplace hint / algorithm identity
          │
          ├──────────────► OpenSSL NID
          │
          ├──────────────► EVP_MD
          │
          ├──────────────► EVP_CIPHER
          │
          └──────────────► EVP_PKEY / key metadata
```

Representative queries include `find_evp_cipher()`, `find_evp_md()`, `hintof_pkey()`, and `hintof_ossl_nid()`.

This does **not** make `crypto_advisor` an OpenSSL wrapper in the broad sense. Its primary responsibility remains identity and metadata. OpenSSL is one backend vocabulary that must be translated into or from hotplace's vocabulary.

That distinction is important when reading the source:

```text
identifier knowledge
        │
        ▼
 crypto_advisor
        │
        ├── hotplace identity
        ├── protocol identity
        └── backend identity
                  │
                  ▼
              OpenSSL
```

## 4. `tls_advisor`: protocol identity

The TLS side is broader than a TLS cipher-suite table. The Revision 1132 resource families still cover alerts, handshake types, extensions, cipher suites, groups, KDFs, PSK modes, AEADs, QUIC frames, transport parameters, and related identifiers.

The `tls_advisor` resource family covers identifiers and parameters for:

```text
TLS
 ├── alert
 ├── handshake
 ├── extension
 ├── cipher suite
 ├── group
 ├── KDF
 ├── PSK mode
 ├── AEAD
 └── secret / protection-space related values

QUIC
 ├── frame
 ├── transport parameter
 ├── error
 └── other QUIC/TLS integration identifiers
```

Therefore the useful abstraction is:

```text
protocol vocabulary
        │
        ▼
   tls_advisor
        │
        ├── TLS identifiers
        ├── DTLS identifiers
        └── QUIC identifiers
```

The fact that QUIC resources are included is significant: `tls_advisor` represents the identifier layer around the TLS/QUIC protocol boundary rather than TLS 1.3 alone.

## 5. The two advisors meet at crypto meaning

The relationship is better described as a **cross-reference** than as a strict pipeline.

```text
                 TLS / DTLS / QUIC
                        │
                        ▼
                  tls_advisor
                        │
                 protocol identity
                        │
             ┌──────────┴──────────┐
             │                     │
             ▼                     ▼
       crypto meaning        protocol metadata
             │
             ▼
       crypto_advisor
             │
       ┌─────┴─────┐
       ▼           ▼
   hotplace     OpenSSL
   crypto       mapping
```

For example, a TLS cipher suite has a protocol-level identity, but its implementation also requires knowledge of the underlying AEAD/cipher, digest, key exchange group, or signature-related parameters. Those pieces belong to different namespaces even when one handshake message brings them together.

## 6. Why this separation matters in protocol code

A protocol implementation should not have to maintain its own copies of every identifier mapping.

A simplified lookup path is:

```text
wire value / configured name
          │
          ▼
     protocol advisor
          │
          ▼
 protocol-level metadata
          │
          ├──────────────┐
          │              │
          ▼              ▼
 crypto_advisor     protocol-specific logic
          │
          ▼
   crypto identity
          │
          ▼
 crypto/basic or backend
```

This becomes particularly useful for TLS and QUIC because the same cryptographic primitive may appear under several protocol-facing names or identifiers.

## 7. TLS and QUIC are structurally connected here

The development-history document describes TLS → DTLS → QUIC as a learning and implementation path. The advisor layer reveals a second, structural relationship:

```text
             TLS resource / identifier layer
                         │
                ┌────────┴────────┐
                ▼                 ▼
               TLS               QUIC
                │                 │
                └────────┬────────┘
                         ▼
                    tls_advisor
```

This should not be confused with the historical development sequence. One is **how the implementation evolved**; the other is **how the current identifier layer is organized**.

## 8. Relation to ASN.1 and OID-based identity

Cryptographic identity also crosses into ASN.1-oriented code through object identifiers and encoded structures.

A useful conceptual path is:

```text
ASN.1 / OID
     │
     ▼
cryptographic identity
     │
     ├── crypto_advisor
     │       │
     │       └── backend mapping
     │
     └── protocol-specific advisor
```

The important relationship here is not that the source spans several directories. It is that an object identifier or algorithm name can acquire different meanings at different architectural levels, and the advisor layer provides a place to normalize those meanings without moving protocol semantics into the crypto backend.

## 9. Resource tables are part of the architecture

The `resource_*.cpp` files should be viewed as data-backed implementation infrastructure, not as miscellaneous lookup helpers.

```text
                    advisor interface
                          │
              ┌───────────┴───────────┐
              ▼                       ▼
      domain-specific logic      resource tables
              │                       │
              └───────────┬───────────┘
                          ▼
                  normalized metadata
                          │
              ┌───────────┴───────────┐
              ▼                       ▼
       protocol consumers       crypto/backend
```

This also explains why advisor tests are valuable even though they do not test cryptographic mathematics. A broken table entry can connect the right algorithm name to the wrong backend representation, or make aliases disagree about the same curve.

## 10. Verification invariants

The existing advisor testcase records several useful invariants:

- advertised feature domains can be enumerated and queried;
- aliases such as `P-256`, `prime256v1`, and `secp256r1` resolve to the same curve metadata;
- cipher resource entries remain consistent across their public name, scheme, algorithm/mode, and backend fetch mapping.

These are **identity invariants**, not primitive correctness tests.

The distinction is useful when navigating the test tree:

```text
crypto/basic tests
    → does the primitive work?

advisor tests
    → does the identity/resource mapping remain coherent?

TLS tests
    → does the protocol consume the resource mapping correctly?
```

## 11. Relation to the TLS/DTLS/QUIC implementation

The advisor layer sits beside, rather than inside, the protocol state machines and wire-format classes.

```text
                  tls_advisor
                       │
          ┌────────────┼────────────┐
          ▼            ▼            ▼
        TLS           DTLS         QUIC
          │            │            │
          └────────────┼────────────┘
                       │
                 protocol logic
                       │
                       ▼
                 crypto services
                       │
                       ▼
                 crypto_advisor
                       │
                       ▼
                 crypto/basic
                       │
                       ▼
                    OpenSSL
```

This is intentionally not a strict call graph. It is an architectural dependency picture: protocol code needs protocol identifiers, and crypto code needs cryptographic identity/backend mappings.

## 12. Architectural consequence

The advisor layer is easy to misunderstand if each file is read independently. The interesting part is not the individual lookup function; it is the fact that hotplace maintains several identifier vocabularies and translates between them.

The architectural relationship is therefore:

```text
       protocol vocabulary
              │
              ▼
         tls_advisor
              │
              │ crypto meaning
              ▼
        crypto_advisor
              │
              │ backend meaning
              ▼
         OpenSSL / EVP
```

while `crypto_advisor` independently also connects to JOSE, COSE, curve/key/digest/signature identities, and other crypto namespaces.

This makes the advisors a **translation and consistency layer** rather than a cryptographic implementation layer.


## 13. TLS resource identity and runtime support policy

The TLS cipher-suite resource table must not be read as a list of cipher suites that the implementation will negotiate.

`sdk/net/tls/advisor/resource_ciphersuite.cpp` is also used as an identifier and diagnostic catalogue. The flags distinguish catalogue presence from operational eligibility:

- `tls_flag_secure | tls_flag_support`: recommended and supported.
- `tls_flag_support` without `tls_flag_secure`: supported by the implementation's resource policy, but not in the resource table's secure/recommended subset; such entries may include legacy or compatibility suites.
- No `tls_flag_support`: recognized metadata may remain available for inspection, but the entry is not eligible for ordinary negotiation.

This distinction is important when interpreting legacy RSA, static DH, and static ECDH entries. Their presence in the resource table alone is not evidence that the handshake can select them. In the reviewed resource definitions, the static DH and static ECDH families are not marked with `tls_flag_support`; ECDHE remains a separate supported key-exchange family.

The relevant implementation gates reinforce this separation:

- `tls_protection_context::select_from()` filters peer-offered cipher suites by `tls_flag_support` before adding them to the supported candidate set.
- In the Trial protocol path, the same selection process filters supported groups by protocol-version eligibility, `tls_flag_support`, and the active `tls_advisor` group policy. Eligible PQC groups are collected ahead of classical groups while preserving peer order within each class; the PQC branch is limited to TLS 1.3 and an OpenSSL 3.5-or-newer build. The peer's `key_share` vector is then filtered against that locally enabled supported-group set while preserving the peer's key-share order. The OpenSSL socket adapter has a separate `SSL_CTX` group-list configuration path and does not use the Trial `tls_advisor` policy. Its checked `openssl_tls_context::set_group_list_checked()` path independently rejects registered sub-224-bit ECDHE names and curve aliases before applying the list; the chainable `set_group_list()` wrapper uses that checked path. An advisor/IANA group identifier is therefore not, by itself, evidence that the current build can execute the exchange.
- The server-side ServerHello cipher-suite setter rejects entries without `tls_flag_support` by default. The explicit `session_debug_deprecated_ciphersuite` option is intended for validating older test vectors that contain deprecated cipher suites, rather than for real-world TLS negotiation or as a way to enable those suites for ordinary use. It is a test/diagnostic compatibility switch, not an operational security-policy recommendation.
- The supported-versions extension only adds versions whose resource hint has `support` enabled.
- The version resource table marks TLS 1.0/1.1 and DTLS 1.0/1.1 unsupported, while TLS 1.2/1.3 and DTLS 1.2/1.3 are marked supported.
- `tls_protection::negotiate()` defaults to TLS specification level 1.2 through 1.3. The explicit-range path cannot lower the effective floor: `protection_context::select_from()` raises a TLS/DTLS lower bound below 1.2, filters offers by the support flag and transport family, and returns `low_version` when no eligible overlap exists.
- DTLS version hints map the DTLS wire value to a TLS specification level. Selection and ServerHello validation use that mapping rather than comparing the DTLS wire values numerically.
- On client-side ServerHello receipt, the selected version is checked whether it came from `supported_versions` or the legacy version field. A TLS/DTLS selection below specification level 1.2 queues fatal `protocol_version` and fails the handshake.

### RFC policy cross-check

The earlier RFC 8996, RFC 9852, and RFC 10015 cross-check remains consistent with the Revision 1149 resource flags. Retaining an identifier in the catalogue does not by itself make it eligible for ordinary negotiation.

- **RFC 8996** deprecates TLS 1.0, TLS 1.1, and DTLS 1.0. The current version-support flags already exclude these from ordinary supported-version advertisement/selection.
- **RFC 9852** updates the TLS security baseline for new protocols using TLS and requires TLS 1.3 for such new protocol designs. This does not mean that an existing general-purpose TLS implementation must remove TLS 1.2 compatibility. DTLS has a distinct deployment and transition context.
- **RFC 10015** updates the TLS 1.2/DTLS 1.2 security guidance, including deprecation of static RSA and finite-field DH key exchange and discouragement of static ECDH. The reviewed resource flags do not make the static DH/ECDH entries ordinarily negotiable.

Accordingly, the retained legacy entries should be understood as protocol-identity/debugging data, not as a recommendation to negotiate those suites. No immediate cipher-suite resource-table change is indicated by this pass.

### ClientHello advertisement mask: resolved source comparison

The trial `tls_composer_construct` ClientHello builder applies a mask containing both `tls_flag_secure` and `tls_flag_support`. Read in isolation, that expression could appear to include secure-only entries. However, the builder obtains entries through `tls_advisor::enum_cipher_suites()`, and that enumeration function already filters the resource table to entries with `tls_flag_support`.

Therefore the effective ClientHello list is still support-gated. The additional `tls_flag_secure` bit in the later mask is redundant; it does not broaden the advertised set to secure-only entries. This resolves the earlier policy-consistency question for the Revision 1149 source.

### Revision 1164 focused addendum — RFC 9325 §4.5 ECDH group minimum

This is a focused source update to the Revision 1149 advisor review; the document-wide Source base remains Revision 1149 and its other historical assessments are not represented as re-audited here.

- **Source checkpoint:** private `source` HEAD `78a36fd1e6b2ed4721f21354830416f55d2cece5` (Revision 1164).
- The TLS group resource table clears `tls_flag_support` for all registered 160-, 163-, 192-, and 193-bit ECDHE groups. The existing Trial group-selection and supported-group serialization gates then omit them from ordinary negotiation; direct key-share generation/serialization and peer ServerHello/HRR group validation apply an additional support check.
- The OpenSSL adapter has an independent `SSL_CTX` configuration path. `openssl_tls_context::set_group_list_checked()` now resolves registered TLS group names and EC curve aliases and rejects a registered ECDHE group whose support flag is disabled before calling `SSL_CTX_set1_groups_list()`. The chainable `set_group_list()` method delegates to the checked form. This keeps explicit adapter configuration from re-enabling the sub-224-bit groups.
- Exactly 224-bit `secp224k1` and `secp224r1` remain enabled by the Trial policy. The OpenSSL adapter passes policy-eligible groups to OpenSSL, whose compiled group support remains authoritative; a backend may reject a permitted curve it does not implement. FFDHE and unrelated PQC groups are not subject to the ECDH curve-size floor.
- Focused regression definitions cover Trial TLS/DTLS offers and selection, key-share generation/processing, and the OpenSSL adapter's checked group-list path. The adapter regression uses P-256 as a backend-supported positive case rather than requiring every OpenSSL build to implement the exact 224-bit curve. DTLS ClientHello parsing accounts for its distinct record and handshake headers. Execution is pending at the exact source checkpoint above.

### Review conclusion

For this revision, the important security property is the separation between:

1. **Identifier recognition** — a cipher-suite code can be named and inspected.
2. **Resource support** — `tls_flag_support` controls whether it enters the ordinary supported set.
3. **Security recommendation** — `tls_flag_secure` distinguishes the recommended subset.
4. **Diagnostic override** — explicitly enabled debug behavior may relax normal restrictions.

This separation is a useful part of the advisor architecture and should remain explicit in future resource-table reviews.

References:

- [RFC 8996 — Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996)
- [RFC 9852 — Updated TLS recommendations](https://www.rfc-editor.org/rfc/rfc9852)
- [RFC 10015 — TLS 1.2 and DTLS 1.2 security updates](https://www.rfc-editor.org/rfc/rfc10015)
- `sdk/net/tls/tls_advisor.hpp`
- `sdk/net/tls/advisor/tls_advisor.cpp` — `enum_cipher_suites()` applies the `tls_flag_support` filter
- `sdk/net/tls/advisor/resource_ciphersuite.cpp`
- `sdk/net/tls/advisor/resource.cpp`
- `sdk/net/tls/protection/tls_protection_context.cpp`
- `sdk/net/tls/tls/handshake/tls_handshake_server_hello.cpp`
- `sdk/net/tls/tls/extension/tls_extension_supported_versions.cpp`
- `sdk/net/basic/trial/tls_composer_construct.cpp`

## Related source documentation

- `sdk/crypto/advisor/README.md`
- `sdk/crypto/advisor/crypto_advisor.md`
- `sdk/net/tls/README.md`
- `sdk/net/tls/advisor/README.md`
- `sdk/crypto/basic/`
- `sdk/net/tls/`
- `test/testcase/crypto/advisor/`
- `test/testcase/tls/`

## Review status

This document reviews the advisor architecture against Revision 1149 source. It retains the earlier Revision 1097 observations as historical context and rechecks the TLS resource-policy assessment against the current resource tables, offer filtering, minimum-version floor, and ServerHello validation gates. The review distinguishes identifier recognition, support eligibility, security recommendation, and diagnostic override. The Revision 1149 source uses the documented support/secure gates. The ClientHello mask question is resolved by the support filter in `tls_advisor::enum_cipher_suites()`; the mask's secure bit is redundant after that filter. Future revisions may add or reorganize resource tables, but the separation between protocol identity and cryptographic identity remains the central architectural point.

## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace architecture review                 │
│ Revision 1149                                │
│ Source base : Revision 1149                  │
│ Documented with GPT-6                        │
│ — architecture, evolution & relationships    │
└──────────────────────────────────────────────┘
```
