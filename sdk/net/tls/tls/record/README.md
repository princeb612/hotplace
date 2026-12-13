## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Documented with GPT-6                        │
│ Source base : Revision 1149                  │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# TLS record

## 1. Role

The record layer represents TLS record framing and content. It connects serialized protocol content to the session's directional protection state, but it is not the handshake state machine and does not define the meaning of a handshake message's fields.

The record abstraction is specific to TLS/DTLS framing. QUIC does not carry TLS handshake bytes inside ordinary TLS records; QUIC carries those bytes in CRYPTO frames and applies packet protection to QUIC packets.

## 2. Data Model

A `tls_record` retains its content type, session association, body size, header range, flags, and DTLS-specific epoch/record-sequence state. Its public interface provides `read()` and `write()`, as well as helpers to add nested records or handshake objects. The concrete record type determines how its body is interpreted and whether protection applies.

```text
tls_record
  ├─ content type / protocol version / declared length
  ├─ session and direction context
  ├─ record body / nested content
  │    ├─ handshake
  │    ├─ alert / other content
  │    └─ protected TLS 1.3 content
  └─ DTLS epoch + record sequence (where applicable)
```

Important distinctions:

- **Record header/body:** record-level framing and fragment bytes; not the same as the handshake header/body nested inside handshake content.
- **Session association:** record parsing/writing uses the associated session and direction to select protocol context.
- **DTLS epoch and sequence:** DTLS record sequencing is held separately from TLS stream records and QUIC packet numbers.
- **Protection decision:** the record path exposes `apply_protection()` and pre/post-processing hooks; actual behavior depends on concrete record type and protocol/session state.

## 3. Behavior Model

### Quick map: record framing and protection

```text
RECEIVE
input bytes -> parse record header -> wait/check declared body length
                                      |
                                      v
                              record body bytes
                                      |
                          protection active for direction?
                              /               \
                            yes                no
                             |                 |
                      decrypt / verify       plain body
                             \                 /
                              v               v
                         content type dispatch
                     handshake / alert / application

SEND
content object -> serialize body -> apply protection when required
                                      |
                                      v
                           construct record header
                                      |
                                      v
                              output byte range

TLS 1.3: encrypted inner content ends with the real content-type byte.
QUIC: no TLS record wrapper; handshake bytes use CRYPTO frames.
```


### Record framing and protected-content dispatch

The base record path has explicit framing and rollback boundaries:

- read() parses the record header first, checks that the declared body is present, and rejects a record length above the implementation's 16 KiB + 2048 bound with a fatal record_overflow alert. Incomplete header/body handling is distinct: an unavailable header returns no_more, while a declared body that is not fully present is treated as bad_data by this path.
- write() serializes the body before the header. If a later step fails, it restores the caller's output buffer to its original size. On DTLS output, the record snapshots the current epoch/sequence unless the record flags explicitly suppress automatic sequence control.
- do_write_header() encrypts only when both the record type's apply_protection() and the direction's session_info protection flag are true. It creates AAD, invokes the protection operation, appends the authentication tag where appropriate, then writes the record header around the protected bytes.
- do_postprocess() runs scheduled handshake actions after record construction; DTLS record sequencing is then advanced separately. This ordering matters when a Finished message changes the protection phase or resets a counter.

### TLS 1.3 inner content type

TLS 1.3's encrypted record is represented through the application_data record class at the outer record layer. Its plaintext carries the content bytes followed by an inner content-type byte. After successful decryption, the reader uses that trailing byte to dispatch the plaintext as alert, handshake, or application data. The outer record content type is therefore not the original inner content type.

The handshake-record path has its own TLS 1.3 preprocessing behavior: it resets the direction's protection state before handling handshake records, and its read path decrypts when that direction is protected. This allows the record/session path to coordinate handshake-phase protection rather than assuming that every handshake record has the same protection status.

### ChangeCipherSpec is a directional state transition

CCS does not mean the same thing in TLS 1.2 and TLS 1.3.

- **TLS 1.2 initial handshake:** each endpoint activates its pending record-protection state at its own CCS. The record sequence for that direction starts at zero at this boundary.
- **TLS 1.2 secure renegotiation:** the old keys remain active independently in both directions. A received CCS is itself read using the old directional state; only after that CCS has been accepted does the implementation move the pending MAC/key/IV into the active slots for that direction. The opposite direction continues using its old state until its own CCS arrives. A duplicate CCS in one direction is rejected.
- **TLS 1.3 / DTLS 1.3 compatibility CCS:** it is a compatibility record only. It does not install keys or reset the record sequence. It must arrive after the ClientHello/HRR/ServerHello stage and before that sender's Finished, and it cannot interrupt a fragmented handshake message.

```text
TLS 1.2 renegotiation
      |
      +-- client -> CCS (old client read/write state)
      |                 |
      |                 v
      |        activate client pending keys
      |        reset client record sequence
      |
      +-- server -> CCS (old server read/write state)
                        |
                        v
               activate server pending keys
               reset server record sequence

TLS 1.3 compatibility CCS
      |
      v
validate stage and sender direction
      |
      v
no key activation / no sequence reset
```

A TLS 1.2 renegotiation refusal using warning-level no_renegotiation can restore the completed handshake state when neither direction has activated new keys. It preserves the old active protection and sequence numbers; it is not equivalent to a fatal alert.

### Negotiated record_size_limit and record overflow

After decryption, the record path checks the plaintext length against the peer's advertised receive limit stored for the opposite direction. If the protected record exceeds that limit, the session queues fatal record_overflow and returns an overflow result. This is separate from the implementation's absolute record/ciphertext bound checked while parsing the record header. The extension value is a peer receive limit, not a local transmit limit copied into both directions. For TLS 1.2 application-data writes, the peer's receive limit is also checked before encryption. An over-limit refusal restores the output buffer and does not consume the record sequence or terminalize the session; failures after serialization/protection state has begun retain the fail-closed behavior.

```text
record from peer direction
          |
          v
parse + decrypt with this direction's keys
          |
          v
plaintext length <= peer's record_size_limit?
          |
       +--+--+
       |     |
      yes    no
       |     |
       v     v
dispatch    fatal record_overflow
content
```

### Rejected TLS 1.3 early-data records at the record boundary

The record reader distinguishes accepted 0-RTT from ciphertext that belongs to an early-data offer which the server rejected:

- HRR rejects 0-RTT; in-flight early-data records are discarded rather than interpreted as the second ClientHello flight.
- If the server did not select PSK identity zero, or the selected ticket has no early-data allowance, the offered early-data ciphertext is not authenticated with the selected PSK's early traffic secret and is discarded.
- Discard accounting uses ciphertext body bytes and a separate record-count ceiling; it is not the ticket's plaintext max_early_data_size. The current path caps rejected records at 64 and applies a bounded aggregate ciphertext limit.
- After early data is rejected but before the client's Finished, the Trial path may attempt decryption with handshake traffic keys to distinguish late 0-RTT ciphertext from the client's second handshake flight. Only an authentication failure is treated as a discard; malformed input and local cryptographic failures remain errors.
- Once inner plaintext is available, the final non-zero byte identifies the TLSInnerPlaintext content type. Alert/handshake/application dispatch then applies its own session-state checks.

This is record-layer handling around 0-RTT rejection, not a promise that rejected application data is accepted or delivered.

### Protocol-specific ciphertext ceilings and DTLS parser rollback

The absolute record-size ceiling depends on the wire protocol and is separate from the negotiated peer receive limit:

| Record family | Absolute body/ciphertext ceiling |
|---|---:|
| TLS plaintext | 2^14 bytes |
| TLS 1.2 ciphertext | 2^14 + 2048 bytes |
| TLS 1.3 ciphertext | 2^14 + 256 bytes |
| DTLS 1.2 record length | 2^14 bytes, including ciphertext |

The negotiated record_size_limit constrains plaintext after decryption; the absolute ceiling constrains the encoded record body. Do not use one value as a substitute for the other. DTLS 1.3 also parses a unified header whose protected sequence and ciphertext are bounded by that record's declared end, not by the remainder of the enclosing UDP datagram.

For DTLS, the record reader stages the parsed epoch and record sequence while decoding the body. If the body is malformed before it has been fully parsed, the reader restores the previous epoch/sequence and returns the caller's cursor to the beginning of that record. A rejected record therefore cannot commit its header state or leave the next parser positioned in the middle of its bytes. A fully consumed record that requests a protocol retry, such as an HRR-triggering ClientHello, preserves the consumed cursor so the caller can discard that complete record.

### Alert state and connection retirement

A fatal alert marks the session terminal before resetting the handshake status, so waiters cannot wake and observe an empty status snapshot before the connection is retired. A warning close_notify updates the closing direction's close-notified status. The alert record parser validates the two-byte alert body and applies the negotiated record-size limit after decryption.

### Receive path

1. The caller passes available bytes, direction, and a mutable position to the record reader.
2. The record parser reads its header and uses the declared record length to determine the body range. A caller must preserve incomplete input until enough bytes are available; one TCP read is not guaranteed to contain exactly one record.
3. The selected record type reads the body. Where protection applies, the record/protection path uses the session's directional cryptographic state and record sequencing context.
4. The resulting content is dispatched according to its type. Handshake content is interpreted by the handshake-message layer; alert and application-data content retain their own semantics.
5. Session state and handshake sequencing are updated by the surrounding protocol path, not inferred solely from the successful creation of a record object.

### Send path

1. The caller creates a record for the intended content type and attaches handshake/content objects or content bytes.
2. Nested content is serialized to form the record body.
3. The record writer constructs the header from the resulting body and protocol context. The protection decision is applied through the record/protection path where required.
4. The serialized record is returned to the caller's output container or callback; socket transmission is outside this class's framing operation.

Read and write operations take the record-protection lock for the selected direction and reject further processing once the session is terminal. The writer also distinguishes refusal before body serialization from failure after serialization starts: after that boundary, record numbers, key state, or transcript-related state may already have advanced. A failed TLS 1.2 stream write therefore fails closed and marks the session terminal, rather than allowing a retry against potentially inconsistent protection state.

There is one deliberate pre-serialization exception for TLS 1.2 stream application data. Before the 64-bit record sequence reaches its maximum, the implementation reserves the final 65,535 sequence values for control traffic and renegotiation. Once that reserve begins, ordinary application-data writes return an exhaustion indication without terminalizing the session. The Trial client path attempts TLS 1.2 renegotiation at this boundary after the handshake is established; the Trial server path attempts it only when both `session_conf_enable_tls12_renegotiation` and `session_tls12_secure_renegotiation` are set, otherwise it retires the transport. This is not a TLS 1.2 KeyUpdate mechanism; if renegotiation cannot safely complete, the connection must be retired before sequence-number wrap.

### Transport-specific boundary

- **TLS over TCP:** parse a stream of records, retaining partial records and allowing multiple records in one input buffer.
- **DTLS over datagrams:** record headers include DTLS-specific sequencing context; datagram boundaries, epoch and sequence handling are not TCP stream semantics.
- **DTLS 1.3 ACK records:** ACK content type 26 carries a length-prefixed `RecordNumber` vector identifying acknowledged records by epoch and record sequence. It does not acknowledge the handshake `message_seq` field. In the current implementation, `tls_record_ack` parses the vector but does not expose the parsed record numbers as application state, and its writer emits an empty vector; do not infer a complete ACK/loss-recovery manager from this record class alone.
- **QUIC:** TLS handshake messages bypass this record framing and enter the QUIC CRYPTO-frame/packet path.

### Real-code example: separate record protection from handshake negotiation

`test/testcase/tls/testcase_tls12_aead.cpp` exercises the record-protection boundary with a captured TLS 1.2 record: it configures the cipher suite and key block, then attempts to decrypt the record and checks the result. The TLS server applet (`test/applet/tlsserver/run_server.cpp`) is the complementary integration example, where the session/backend invokes record processing below the application callback.

```text
focused testcase: fixed secret/randoms -> key block -> record decrypt/check
live server:      socket/session -> handshake state -> record protection -> application bytes
```

Use the testcase to reason about record inputs and cryptographic outputs; use the applet to reason about where records sit in the connection lifecycle. They answer different questions.

- `testcase_gpt_record_limits.cpp`, `testcase_gpt_record_sequence.cpp`, and `testcase_gpt_record_transport.cpp` cover negotiated/absolute record limits, sequence transitions, and transport-facing record behavior.
- `testcase_gpt_renegotiation_ccs.cpp` covers the independent TLS 1.2 directional CCS transitions.
- `testcase_gpt_early_data.cpp` and `testcase_gpt_early_data_buffer.cpp` cover record-level early-data acceptance/rejection and bounded discard behavior.

## 4. Relationships
- Parent module: [TLS implementation](../../README.md).
- [Handshake messages](../handshake/README.md) — structured handshake content inside records.
- [Extensions](../extension/README.md) — extension data nested in handshake messages.
- [TLS protection](../../protection/README.md) — cryptographic state and protected record processing.
- [TLS session support](../../session/README.md) — directional state and protocol coordination.
- [DTLS record publisher](../../dtls_record_publisher.md) — datagram-specific record publication.
- [QUIC integration](../../quic/README.md) — CRYPTO frames and packet protection instead of ordinary TLS record framing.

## 5. References
- [RFC 5246 — TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246)
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 6347 — DTLS 1.2](https://www.rfc-editor.org/rfc/rfc6347)
- [RFC 9147 — DTLS 1.3](https://www.rfc-editor.org/rfc/rfc9147)
