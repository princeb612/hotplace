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

# Trial Socket and TLS Composer

## 1. Role

The trial backend composes socket I/O, asynchronous producer/consumer buffering, TLS/DTLS session state, and handshake construction. The socket classes provide transport-specific send/receive operations; `secure_prosumer` and `secure_client_socket` connect those operations to secure session processing; `tls_composer` constructs handshake flights and publishes encoded output through callbacks.

The composer is not a socket, does not own the network destination, and does not parse arbitrary incoming bytes itself. Its progress depends on the receive/session path updating handshake status.

## 2. Data Model

The diagram below is a responsibility map, read from the network edge toward handshake construction and then back toward output. Each row names a component boundary and the work assigned to it; the arrows describe conceptual dependency/flow, not a single synchronous call stack.

```text
  NETWORK EDGE
  trial socket / secure_client_socket
  - transport-specific send/receive operations
                 |
                 v
  I/O + BUFFER COORDINATION
  client_socket_prosumer / secure_prosumer
  - moves received and outgoing data between socket I/O and secure processing
  - coordinates producer/consumer work
                 |
                 v
  PROTOCOL STATE
  tls_session + tls_protection
  - handshake progress, negotiated protocol/version, and traffic protection
                 ^
                 | status is updated by receive/session processing
                 |
  HANDSHAKE CONSTRUCTION
  tls_composer
  - chooses the next handshake action from the current session status
  - constructs and serializes handshake output
                 |
                 v
  OUTPUT HAND-OFF
  callback carrying encoded bytes
  - gives the prepared bytes to the caller's send/publish path
  - transport-specific code handles TLS records, DTLS datagrams,
    or QUIC packets/CRYPTO frames
```

In short, the socket moves bytes, the prosumer coordinates I/O and buffering, the session/protection objects hold protocol state, and the composer reacts to that state to build the next handshake output. The callback is only the hand-off point; it does not itself mean the bytes have reached the peer.

The server-side adapter/builder selects and exposes a socket implementation; it is not the handshake driver. The detailed execution order and transport-specific publication paths are described in Behavior Model.

## 3. Behavior Model

### Transport-specific publication

| Session type | Encoding/publication path | Transport behavior |
|---|---|---|
| TLS | Handshake messages → TLS records | TCP byte stream |
| DTLS | Handshake messages → DTLS records → fragmentation/publication | UDP datagrams with peer address |
| QUIC / QUIC2 | TLS 1.3 handshake bytes → CRYPTO frames → QUIC packets | UDP datagrams with QUIC packet/stream state |

QUIC is not TLS-over-UDP or DTLS. Its handshake messages and key schedule are related to TLS 1.3, but QUIC has its own packet-number spaces, packet protection, and frame encoding.

### 3.1 Client handshake flow

The client calls `tls_composer::handshake(from_client, timeout, callback)`. The composer constructs a ClientHello and then waits for state transitions produced by the receive/session path.

```text
handshake(from_client)
  -> construct ClientHello and extensions
  -> serialize handshake
       TLS  -> TLS record(s)
       DTLS -> DTLS record publisher / fragmentation
  -> callback sends encoded output
  -> receive path parses peer response and updates tls_session status
  -> composer waits for expected status
  -> handle ServerHello / HelloRetryRequest
  -> wait for server handshake prerequisites
  -> construct client flight for negotiated TLS version
  -> publish client flight
  -> wait for expected Finished status
```

DTLS may first receive HelloVerifyRequest and resend ClientHello with a cookie. TLS 1.3 and TLS 1.2 have different handshake prerequisites and client flights; they must not be collapsed into one generic flight. The wait conditions are status flags set by session processing, not direct reads performed by the composer.

The QUIC client path is separate. It places ClientHello in CRYPTO data inside an Initial packet, uses `quic_packet_publisher`, and waits for TLS-derived handshake status. It does not serialize an ordinary TLS record around the handshake. Some QUIC client-flight operations remain incomplete/commented in the current trial source, so class existence must not be read as proof of a complete general-purpose QUIC client.

ClientHello customization is exposed through `set_client_hello_configure(...)`, which must be configured before handshake status advances. The callback edits the constructed handshake object; it does not take over record serialization or transport publication. The construction order is significant: standard extensions are added first, the optional RFC 9973 type-33 marker is added when that external-PSK certificate-authentication profile is enabled and eligible, the application callback runs, and `pre_shared_key` is appended last as required by TLS 1.3. The same callback runs for ClientHello2 after HRR; the retry uses the retained emitted-PSK snapshot and recalculates the binder for the HRR transcript rather than treating a mutable PSK store as the source of truth.

For a mixed TLS 1.2 / TLS 1.3 offer, the composer preserves the TLS 1.3 suite order and places `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (0xc02f) first among the offered TLS 1.2 suites when that suite is enabled. If the suite is absent from the locally enabled offer, the composer does not insert it. This is client-offer ordering; server-side preference and suite eligibility remain separate decisions.

For a TLS 1.2 ClientHello, the composer also inspects the cipher suites that it actually added. If at least one offered suite is CBC, it automatically adds the RFC 7366 Encrypt-then-MAC extension so the peer can safely select that CBC suite. This automatic offer is limited to TLS (not DTLS) and does not add EtM when the TLS 1.2 offer contains no CBC suite; the explicit session option can still request the extension independently. TLS 1.3 is unaffected. This is an offer-side compatibility behavior: server-side CBC eligibility still depends on the peer having offered EtM, and the selected CBC handshake must echo the extension.

The `supported_groups` and `key_share` offers are also filtered by the requested protocol-version range. Legacy Brainpool identifiers are retained only when the range includes TLS 1.2; TLS 1.3-specific Brainpool identifiers, FFDHE groups, and PQC groups are offered only when TLS 1.3 is in range. FFDHE is not offered for TLS/DTLS 1.2, where RFC 10015 prohibits the FFDHE cipher-suite family. The PQC preference list is compiled only for OpenSSL 3.5-or-newer builds, and the selected groups must still pass local capability and group-policy checks.

### 3.2 Server handshake flow

`tls_composer::session_status_changed(status, from_server, timeout, callback)` is the server-side entry point when the parser advances session state.

```text
incoming bytes / packet
  -> secure prosumer receive path
  -> TLS/DTLS or QUIC parser
  -> tls_session status changes
  -> tls_composer::session_status_changed(...)
       ClientHello
         -> TLS/DTLS phase 1, or QUIC server handshake
         -> construct server handshake flight
         -> serialize/publish through selected transport path
       ClientFinished
         -> TLS 1.2 phase 2 may emit CCS + Finished
         -> TLS 1.3 server flight has Finished in phase 1
```

For DTLS, phase 1 may emit HelloVerifyRequest before a cookie-validated ClientHello proceeds. For QUIC, server handshake data is published in QUIC packets containing CRYPTO frames. The public role-specific methods are asymmetric: client `handshake(from_client, ...)` is not a general server entry point, and the client-side status callback path is not implemented symmetrically.

For a TLS 1.3 main-handshake client-authentication request, the server can configure `set_main_handshake_certificate_request(...)` before processing the peer ClientHello. The configure callback must add a non-empty `signature_algorithms` extension. The composer emits the CertificateRequest only when the negotiated authentication path permits certificate authentication: ticket-resumption PSKs remain PSK-only, and an external PSK is certificate-authenticated only after successful RFC 9973 type-33 negotiation. The client responds with an empty Certificate when no complete client certificate/private-key pair is configured, or with Certificate and CertificateVerify when the pair is available, followed by Finished. A half-configured identity is rejected before the client flight is serialized.

### Direct message construction versus handshake orchestration

The construction testcases exercise a lower-level path than the composer's role-specific handshake drivers. Keep these two uses distinct:

- `tls_composer::construct_client_hello(...)` and `construct_server_hello(...)` construct a typed handshake object and its fields/extensions. They do not by themselves wrap it in a record, serialize wire bytes, send it, or complete a handshake.
- The caller owns the next step: attach the returned handshake to the applicable record/ciphertext representation, then serialize it or hand it to a publisher.
- `tls_composer::handshake(...)` and `session_status_changed(...)` are orchestration entry points. They use session status and protocol/version-specific flow to decide which message or flight to construct and publish.

#### Construction path shown by the TLS testcase

```text
testcase_construct_tls.cpp
  -> create tls_session + tls_record_handshake
  -> tls_composer::construct_client_hello / construct_server_hello
       -> typed handshake + extensions
  -> record << handshake
  -> record.write(direction, bytes)
  -> testcase checks the returned status
```

The testcase repeats this pattern for selected TLS 1.2/1.3 groups and versions. Other messages are assembled through record builders and `add(...)` callbacks; where protection is required, construction depends on the session's applicable protection state. The source's successful status check is not automatically a byte-for-byte known-answer assertion.

#### DTLS construction paths

```text
DTLS 1.2 testcase
  -> construct handshake / record collection
  -> construct_record_fragmented(...)
  -> DTLS record publisher
  -> callback sends individual datagrams

DTLS 1.3 testcase
  -> construct handshake content
  -> dtls13_ciphertext / DTLS 1.3 record representation
  -> record.write(direction, bytes)
  -> testcase status check
```

The two DTLS 1.2 testcases also explore different record grouping modes: individual handshake records versus multiple handshakes grouped for publication and then rearranged/reassembled on the receive side. This tests the datagram-specific record path, not just TLS-over-TCP framing. DTLS 1.3 uses its own ciphertext/record representation and should not be described as the same fragmentation path.

These are deliberately direct construction exercises: they isolate message/record creation and selected session-state dependencies. They are not substitutes for following the live composer handshake, which additionally waits for peer-driven session status and chooses the next flight. Conversely, the live composer overview should not be duplicated in each testcase document.

### 3.3 Callback and lifetime boundary

The composer callback is the hand-off for already encoded output. TLS passes record bytes; DTLS delegates record fragmentation/publication; QUIC delegates packet/frame construction. On a server-managed TLS Session, the Trial socket transfers serialized output into the Session's `network_wire_stream` Send Queue; Network Server owns native send progression and completion. Standalone or pre-Session use retains the adapter-local Wire flush path. DTLS and QUIC keep their datagram/packet publication paths. Keep three independently traceable paths in mind: socket I/O, session-status advancement, and record/packet publication.

### 3.4 TLS 1.3 post-handshake authentication

Post-handshake authentication (PHA) is a TLS 1.3 operation after the main handshake has completed. It is not a second TLS 1.2-style renegotiation.

The server-side composer requires a completed one-RTT session, the client's `post_handshake_auth` offer, and an eligible authentication context. It creates a protected `CertificateRequest` carrying a caller-supplied, unique and unpredictable `request_context` (at most 255 bytes). The client must answer the matching pending request:

```text
server: request_post_handshake_auth(request_context, configure, send)
   |
   v
protected CertificateRequest
   |
   v
client matches request_context
   |
   +-------------------------------+
   |                               |
   v                               v
authenticate_post_handshake_auth  decline_post_handshake_auth
   |                               |
   v                               v
Certificate                        empty Certificate
CertificateVerify                  Finished
Finished
   |                               |
   +---------------+---------------+
                   |
                   v
           server validates response
```

The authenticated response requires a configured client certificate and private key, plus a signature scheme permitted by the matching request. The decline path intentionally sends an empty Certificate followed by Finished; a locally configured identity does not force the client to authenticate.

The current eligibility checks distinguish authentication contexts rather than treating every PSK alike:

- A full handshake without PSK authentication can use the PHA path.
- Ticket resumption is handled under the [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) path.
- An external PSK can use PHA only when the [RFC 9973](https://www.rfc-editor.org/rfc/rfc9973) certificate-authenticated external-PSK profile (extension type 33) was successfully negotiated. An ordinary external PSK without that profile is not sufficient.

These composer entry points currently require a TLS 1.3 `tls_session`; do not infer DTLS or QUIC PHA support from the shared handshake/message types.

### 3.5 TLS 1.3 KeyUpdate: directional traffic-secret rotation

KeyUpdate is a post-handshake TLS 1.3 control message. It does not restart negotiation or replace both directions at once. Each direction advances its own application traffic-secret generation.

```text
peer sends KeyUpdate(request_update = 1)
  protected with the current write traffic key
                 |
                 v
receiver authenticates and parses KeyUpdate
                 |
                 v
advance the peer's read traffic secret / key / IV
                 |
                 v
record a pending response obligation
                 |
                 v
tls_composer::send_key_update_response(direction, send)
                 |
                 v
send protected KeyUpdate(request_update = 0)
                 |
                 v
advance this direction's write traffic secret / key / IV
                 |
                 v
reset this direction's record number and key-usage counter
```

The one-byte `request_update` value must be 0 or 1. The sender must have completed its Finished message before KeyUpdate; a sender cannot issue another requested update while its previous request remains outstanding. The source enforces a sending-endpoint generation limit and does not apply that cap as a receiver-side limit.

In the current implementation, the KeyUpdate handshake message is accepted only for TLS 1.3 stream sessions. It is rejected for DTLS and QUIC: DTLS 1.3 requires ACK-gated epoch transitions and old-epoch key retention, while QUIC uses its own transport-level key-update procedure and must not carry the TLS KeyUpdate message.

The callback uses the `return_t` form so a transport send failure is propagated. If a KeyUpdate record has already advanced the sending direction's key and the transport callback then fails, the session is marked terminal because delivery is ambiguous; the old session must not be reused as though the update had not happened.

### 3.6 TLS 1.2 renegotiation is a different mechanism

TLS 1.2 renegotiation is a new handshake within an existing TLS 1.2 connection. It is not the TLS 1.3 KeyUpdate operation, which rotates application traffic keys without repeating certificate/key-exchange negotiation.

```text
TLS 1.2 peer HelloRequest / local renegotiation trigger
                    |
                    v
trial_tls_client_socket::send()
                    |
                    v
tls_composer::handshake(TLS 1.2)
                    |
                    v
renegotiation handshake completes
                    |
                    v
application data is serialized and sent
```

The Trial client answers a peer-initiated renegotiation before sending the caller's application bytes. It can also attempt renegotiation when the established TLS 1.2 record sequence reaches its reserved boundary. The server send path coordinates with a peer-initiated exchange and avoids sending application data under the old connection state while renegotiation is pending. These are TLS 1.2-specific socket/composer behaviors; they should not be generalized to TLS 1.3.

### Callback result and session lifetime

The `return_t` callback overload is the error-reporting boundary for composed output. The composer can propagate a transport write failure instead of treating callback invocation as successful delivery. Some serialization steps also advance transcript, request-context, or traffic-key state before the callback runs. If a later send fails after such a state change, the affected session is retired rather than retried with partially advanced state.

### Real-code example: trace from server option to publication path

`test/applet/tlsserver/run_server.cpp` selects the trial backend when `option_flag_trial` is set, builds the server socket, and then uses `network_server` callbacks for application data. The callback's `session->send(...)` is above the composer: it submits bytes to the session and does not manually serialize TLS records, DTLS records, or QUIC packets.

```text
trial backend selected
  -> server socket / TLS session
  -> tls_composer handshake and publication
       TLS  -> TLS records
       DTLS -> DTLS records / datagram publication
       QUIC -> CRYPTO frames / QUIC packets
  -> network/session transport
  -> application callback
```

Use the applet to understand the caller lifecycle and this composer model to inspect transport-specific serialization. This is not evidence that every TLS/DTLS/QUIC option has identical feature support.

### PSK provisioning and binder processing are below the composer

The composer participates in the handshake serialization path, but it is not the owner of PSK derivation or credential storage. An application first derives/provisions the credential; the session and protection layers decide which credential is eligible and verify the binder. The composer constructs the ClientHello and publishes its encoded handshake through the selected transport path.

~~~text
application / credential setup
  -> tls_psk_importer::derive()       [RFC 9258, when used]
  -> tls_session PSK store
  -> tls_composer ClientHello construction
  -> pre_shared_key extension
       -> identity list + per-identity binder
       -> HRR retry uses retained offer snapshot
       -> binder recalculated for retry transcript
  -> server lookup / binder verification
  -> negotiated session and key schedule
  -> composer callback
       TLS  -> TLS record / TCP
       DTLS -> DTLS record / UDP
       QUIC -> CRYPTO frame / QUIC packet (separate runtime path)
~~~

Three PSK classes must remain distinct: ticket-backed resumption uses res binder, ordinary externally configured PSKs use ext binder, and RFC 9258 imported PSKs use imp binder. The imported identity includes application-supplied context and target-protocol/KDF metadata. Imported-PSK runtime selection is currently limited to TLS 1.3 and DTLS 1.3; QUIC's use of TLS 1.3 handshake semantics does not imply that this imported-PSK path is enabled for QUIC.

After HelloRetryRequest, ClientHello2 must use the retained ClientHello1 offer provenance rather than treating a mutable credential store as the original offer. The server's selected_identity is the position in the ClientHello identity vector, not an index into a server-side cache. These are session/extension invariants that the composer must preserve by constructing the retry from the correct state.

## 4. Relationships
- `secure_prosumer.hpp/.cpp` — secure I/O composition and status coordination.
- `secure_client_socket.hpp/.cpp` and `trial_tls_server_socket.hpp/.cpp` — client/server secure socket integration.
- `client_socket_prosumer.hpp/.cpp` — asynchronous socket I/O and buffering.
- `tls_composer.hpp/.cpp` — handshake dispatch and callback boundary.
- `tls_composer_construct.cpp` — ClientHello and extension construction.
- `tls_composer_tls_handshake.cpp` — TLS/DTLS handshake flights and status waits.
- `tls_composer_quic_handshake.cpp` — QUIC-specific handshake and packet publication.
- `../server_socket_adapter.hpp/.cpp`, `../server_socket_builder.hpp/.cpp` — backend selection.
- [Trial backend](README.md), [network server](../../server/README.md), and [TLS implementation](../../tls/README.md).
- [TLS/DTLS construction testcases](../../../../test/testcase/tls/README.md) — direct construction, serialization, fragmentation, and assertion boundaries; see also `testcase_construct_tls.cpp`, `testcase_construct_dtls12_1.cpp`, `testcase_construct_dtls12_2.cpp`, and `testcase_construct_dtls13.cpp`.

## 5. References
No external references are currently listed.

