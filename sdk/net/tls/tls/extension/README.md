## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1165                    │
│ Source base : Revision 1165                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# TLS extensions

## 1. Role

The extension layer represents typed extension data nested inside handshake messages. It is responsible for the extension envelope and type-specific payload representation; the surrounding handshake/session logic decides whether an extension is permitted, meaningful, negotiable, or actionable for the current role and protocol version.

Extension type metadata from `tls_advisor` is not itself the payload parser. The advisor maps identifiers to protocol hints; concrete extension objects read and write extension values.

## 2. Data Model

A `tls_extension` is associated with its parent `tls_handshake` and carries an extension type, body size, header range, and total encoded size. Its interface separates `read()`/`write()` from overridable header/body routines. The handshake owns the extension collection, and the extension's parent link provides the context in which its payload is interpreted.

```text
tls_handshake
  └─ tls_extensions
       └─ tls_extension
            ├─ extension type
            ├─ declared body length
            ├─ parent-handshake association
            └─ type-specific payload fields
```

Important intermediate data:

- **Extension envelope:** type and length delimit one extension payload within the parent handshake's extension list.
- **Typed payload:** extension-specific fields such as ALPN protocol names, supported versions/groups, key shares, PSK identities/binders, or QUIC transport parameters.
- **Parent handshake:** provides message context; the same extension identifier may be subject to different role/version/message rules depending on where it appears.
- **Negotiated result:** parsed offer values and selected negotiated values are distinct state. The extension object represents the received or composed value; session/protection or QUIC integration owns the negotiated result.

## 3. Behavior Model

### Parse path

1. A handshake parser reaches an extension list and invokes the extension reader with the parent handshake, direction, input range, and mutable position.
2. The extension envelope parser reads the type and declared payload length, bounding the extension body.
3. Type-specific parsing constructs or selects a concrete representation and decodes its payload.
4. The completed extension is retained in the parent handshake's extension collection. The parser's job is to represent the received value; contextual validation and negotiation remain with the calling protocol path.
5. Session logic interprets the extension in context: for example, offered versus selected protocol versions, client versus server role, and whether the extension is allowed in that message.

### Write path

1. The caller attaches a typed extension object to a handshake and fills its payload fields.
2. The extension writer serializes the payload, computes its body length, and writes the type/length envelope.
3. The parent handshake serializes the extension list as part of its own body. The handshake's outer length is therefore distinct from each extension's length.
4. The complete handshake bytes are passed to the selected TLS record, DTLS publication, or QUIC CRYPTO-frame path.

### Parse result versus negotiated result

```text
extension type + declared length
             |
             v
      bounded payload bytes
             |
             v
     concrete extension parser
             |
             v
      typed extension fields
             |
             +----------------------+
             |                      |
        syntax/length error      parse succeeds
             |                      |
         reject input                v
                           handshake/session context
                         role + message + TLS version
                                      |
                            +---------+---------+
                            |                   |
                       permitted/useful      not permitted
                            |                   |
                    negotiation consumer    reject/ignore/error
                            |
                 protection / ALPN / QUIC state
```

The final contextual branch is not decided by the envelope parser alone. A payload can be structurally decoded yet still be invalid or unusable for the current handshake message, endpoint role, or negotiated protocol version.

### Context and limits

A recognized extension identifier does not prove that its payload is supported or valid in every handshake message, role, or TLS version. Parsing, protocol validation, negotiation, and applying the negotiated result are separate steps.

ALPN contributes to application-protocol selection; it does not route HTTP requests. QUIC transport parameters contribute to QUIC connection configuration; they do not construct packets. Those consumers remain outside the extension representation layer.

For the Trial TLS server path, the ALPN extension parser is also the semantic boundary for server-side no-match policy. The advisor parses the ClientHello `ProtocolNameList` into complete length-prefixed opaque identifiers; a zero-length or truncated entry produces a fatal `decode_error`, and a substring embedded within another identifier is not considered an offer. Only an exact entry can be selected and returned. In strict mode, an empty server list or no exact match is converted from `handshake_failure` to a queued fatal `no_application_protocol` alert, and handshake status is reset. The Trial server receive path flushes fatal alerts before retiring the session for both TLS 1.2 and TLS 1.3. TLS 1.2 carries the selected protocol in ServerHello; TLS 1.3 carries it in EncryptedExtensions. A ClientHello without ALPN does not enter this server-side selection parser path. `session_conf_no_strict_alpn` and PCAP replay bypass only the strict no-match rejection; they do not disable selection when an exact match exists. The malformed zero-length and truncated-entry cases are exercised by the ClientHello extension parser tests. On the TLS client path, the current `protection_context` retains the exact ALPN `ProtocolNameList` emitted in ClientHello, including across negotiated-context selection. When the server acknowledges ALPN in TLS 1.2 ServerHello or TLS 1.3 EncryptedExtensions, the client requires exactly one selected `ProtocolName` and checks it against the complete entries in that retained offer. An unsolicited or unoffered selection, a zero-length or truncated selected `ProtocolName`, or a multi-entry server response queues fatal `illegal_parameter`, resets the handshake, and is not published as the negotiated ALPN secret. Malformed extension framing continues to use the fatal `decode_error` path. The server-side no-strict option does not weaken this client-side check.

### TLS 1.3 Cookie and HelloRetryRequest

The TLS 1.3 `cookie` extension (type `0x002c`) carries a non-empty opaque value in a uint16-length-prefixed vector. Its permitted wire contexts are deliberately narrow:

- Server to client in a TLS 1.3 HelloRetryRequest.
- Client to server in the second ClientHello sent in response to that HRR.

An initial ClientHello, an ordinary ServerHello, or another handshake message must not carry this extension. ClientHello2 copies the Cookie bytes from HRR exactly; it does not generate a replacement or reinterpret the opaque contents. The extension codec checks the vector bounds and message/direction context. The handshake layer retains the expected Cookie in Session state, inserts it automatically when composing ClientHello2, checks that the peer echoed the expected bytes, and retires the state after the final ServerHello or a new initial ClientHello.

A Cookie may accompany a key-share HRR or be the only retry extension. For a Cookie-only HRR, the client preserves the original ClientHello1 `key_share` values; it changes no key-share group because the server did not select a new one. When HRR includes `key_share`, the normal selected-group replacement rules still apply.

`tls_extension_cookie` exposes `set_cookie()` and `get_cookie()` for the opaque value. The server application is responsible for generating the token and protecting/validating its contents (for example, binding the ClientHello transcript and peer address). The in-tree session path checks the exact echo against the Cookie it sent; it does not generate a token or provide a stateless cookie-authentication service.

### TLS 1.3 PSK is a special extension path

The pre_shared_key extension is not only a typed identity/binder payload. Its correctness depends on the enclosing ClientHello serialization, the credential record associated with each identity, the transcript checkpoint, and the negotiated cipher-suite hash.

Credential provenance selects the binder label and metadata source:

| Credential class | Binder label | Key metadata |
|---|---|---|
| TLS 1.3 resumption ticket | res binder | Original ticket cipher suite/hash and ticket lifetime/scope |
| Ordinary external PSK | ext binder | Application-configured hash and SNI/ALPN scope |
| RFC 9258 imported PSK | imp binder | ImportedIdentity target protocol/KDF and target hash |

For imported PSKs, the application supplies the EPSK context; the importer constructs the serialized ImportedIdentity and diversified IPSK. The EPSK-associated hash and target KDF have distinct roles, and the target hash is used for the TLS/DTLS 1.3 binder/key-schedule path. Imported-PSK runtime selection is not enabled for TLS/DTLS 1.2, 0-RTT, or QUIC.


- On the client write path, `tls_handshake_client_hello.cpp` serializes the complete ClientHello first, locates the PSK binder vector in that final message, and patches each binder using the corresponding offered ticket's cipher-suite hash. Multiple cached tickets retain their own suite/hash metadata; the current connection's provisional suite is not a substitute for each ticket's original suite.
- On the server read path, `tls_extension_pre_shared_key.cpp` parses identity and binder vectors as paired entries, searches cached tickets in client preference order, checks the ticket's server-side issuance timestamp/lifetime and hash length, and verifies the binder against the truncated ClientHello transcript. The server does not trust the client-reported obfuscated age as the authoritative ticket lifetime.
- After HelloRetryRequest, the selected cipher suite is fixed. ClientHello2 remains in the HRR transcript flow, and a PSK with a different hash cannot be selected. HelloRetryRequest itself must not contain `pre_shared_key`.
- ServerHello `selected_identity` is checked against the identities actually emitted in the latest ClientHello, the offered `psk_key_exchange_modes`, the required key_share condition, and the selected suite's hash.
- The server may accept early data only for identity zero and only when the ticket's version, cipher suite, ALPN, and early-data allowance match. EncryptedExtensions is the acceptance signal; ClientHello2 after HRR does not carry `early_data`.

These are handshake-context rules, not properties established by successful extension-body parsing alone. See the PSK and early-data testcase sources for selected examples; they are not a claim of complete RFC 8446/RFC 9257 conformance.

### Extension ordering and pre-binder validation

The extension list parser performs some checks before it invokes a type-specific parser. This is important for PSK because parsing `pre_shared_key` can verify a binder and terminate the ClientHello parse with an alert.

- Duplicate extension types are rejected before the duplicate payload can overwrite state from the first occurrence.
- For ClientHello, `pre_shared_key` must be the final extension. The parser checks this from the declared extension length before parsing its body.
- A ClientHello PSK offer must include `psk_key_exchange_modes`; the parser checks for it before entering the PSK binder parser.
- The RFC 9973 type-33 profile has order-independent forbidden-combination handling: the bounded extension-header pre-scan rejects a ClientHello containing both `cert_with_extern_psk` and `early_data`, regardless of their order.
- When type 33 is present, the parser records the offer state before the PSK binder parser runs. It also requires `key_share`, `supported_groups`, and `psk_key_exchange_modes`, with `psk_dhe_ke` enabled. After the full extension list is parsed, it verifies the complete ClientHello companion set; the ServerHello acknowledgement must be accompanied by `key_share` and `pre_shared_key`.

```text
ClientHello extension block
          |
          v
bounded header pre-scan
  └─ type 33 + early_data? ---- yes ---> fatal illegal_parameter
          |
          v
parse extension envelopes in wire order
  ├─ duplicate type? ---------- yes ---> reject
  ├─ PSK is final? ------------ no ----> reject
  ├─ PSK modes present? ------- no ----> reject
  ├─ type 33 companions valid? no ----> reject
  └─ parse PSK identities + binders
          |
          v
complete-list profile validation
          |
          v
handshake/session negotiation
```

The type-33 offer flag is deliberately recorded before PSK binder validation: a malformed or invalid binder can stop extension parsing before the ClientHello body is processed. Recording the profile offer only in the later ClientHello body pass would lose the information needed to classify the failure and enforce the profile's rules.

### Cached-ticket lifetime and selected identity

The server does not use the peer's obfuscated ticket age as the authoritative cache-expiration clock. It checks each cached ticket against the server-side issuance timestamp and bounded lifetime, including entries not present in the current ClientHello. This identity-independent sweep matters after HRR because hash-incompatible identities can be filtered from ClientHello2. Expired entries are retired after the ClientHello identity-order checks have had access to the original metadata; parser-failure cleanup also retires entries discovered during a failed PSK parse.

The expiration sweep runs before the offered-identity compatibility loop. Consequently, a cached ticket that is filtered out of ClientHello2 because its hash does not match the HRR-selected suite is still checked for expiration and marked for retirement. Actual removal is deferred until the ClientHello post-processing path has validated the retry identity ordering; if extension parsing fails, its failure cleanup retires the expired entries instead. This separates cache hygiene from the set of identities that happened to survive HRR filtering.

~~~text
server ticket-cache snapshot
          |
          v
check every ticket timestamp + bounded lifetime
          |
          v
ClientHello wire-order identities
          |
          v
skip expired / hash-incompatible / bad-length candidates
          |
          v
verify binder for first eligible candidate
          |
          v
selected_identity = index in ClientHello wire list
          |
          v
retire expired cache entries after order validation
~~~

A selected index is never a server cache-vector index. For example, if an expired SHA-384 ticket is first in the offer and a valid SHA-256 ticket follows after HRR, the expired entry is skipped and the second offered identity remains wire index 1 if selected.


For selection, the server walks the wire identities in client preference order. A ticket identity collision retains the ticket path's precedence over an external PSK with the same identity. A ticket candidate must have a TLS 1.3 suite/hash, a PSK length and binder length matching that hash, and—after HRR—a hash matching the fixed retry suite. External PSKs are checked against their configured hash, SNI/ALPN scope, and an actually negotiable offered suite. The selected index remains the position in the ClientHello identity vector, not an index into either server-side store.

The implementation also checks the binder against the truncated ClientHello transcript using the selected PSK's hash. Only after the binder, mode, suite/hash, and key-share constraints pass does the server publish the selected identity for the later key schedule. Client-side ServerHello processing independently validates that the returned index is in range and corresponds to the identity it actually offered. If an ordinary non-imported candidate with the same wire identity fails because its binder/hash length or transcript check does not match, the server clears its provisional Early Secret and binder diagnostics before retrying the imported-PSK record with its own target hash. Identity equality alone therefore does not prove that the two credential classes are interchangeable.

### Real-code example: extension parsing is not negotiation by itself

Use `sdk/net/tls/tls/extension/tls_extensions.cpp` and `tls_extension_pre_shared_key.cpp` to trace extension-order checks, type-33 preconditions, ticket selection, and binder verification. Use `test/applet/tlsserver/run_server.cpp` to see where extension handling fits: command-line options select the allowed TLS versions, backend, certificate family, and related parameters, then the handshake/session path processes peer extensions. The extension reader creates typed representations; later handshake logic decides whether an extension is valid for that message and whether its value is acceptable in context.

```text
wire extension envelope -> typed extension object
  -> parent handshake extension collection
  -> role/message/version checks
  -> negotiated session state (where applicable)
```

Do not treat successful decoding of an extension payload as proof that the peer's offer was accepted. The applet demonstrates configuration/integration; focused handshake tests are needed for a particular extension's exact negotiation rule.

### Client supported-version advertisement

`tls_extension_client_supported_versions::add()` looks up the version hint and appends the identifier only when the hint exists and its `support` field is enabled. The extension therefore advertises locally eligible versions, not every version that the advisor can name. The version table keeps legacy TLS/DTLS 1.0 and 1.1 identifiers recognizable while excluding them from the ordinary ClientHello supported-version list.

This is an advertisement filter, not the entire negotiation policy: the server-side protection-context selection also enforces the TLS-specification 1.2 floor and checks the transport family.

## 4. Relationships
- Parent module: [TLS implementation](../../README.md).
- [Handshake messages](../handshake/README.md) — extension collection and enclosing message context.
- [TLS advisor](../../advisor/README.md) — extension identifiers and protocol hints.
- [TLS session support](../../session/README.md) — negotiation state and selected parameters.
- [TLS protection](../../protection/README.md) — negotiated algorithms, transcript, and key schedule.
- [QUIC integration](../../quic/README.md) — QUIC transport parameters and TLS 1.3 handshake integration.
- [HTTP/2](../../../http/http2/README.md) — ALPN-selected application protocol path.

## 5. References
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 7301 — TLS Application-Layer Protocol Negotiation (ALPN)](https://www.rfc-editor.org/rfc/rfc7301)
- [RFC 9001 — Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001)
