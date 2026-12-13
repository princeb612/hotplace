## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Source base : Revision 1149                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```
# DTLS record arrangement

## 1. Role

This document records the session-level receive-side ordering adapter that turns possibly reordered UDP datagrams into the next expected DTLS record for the shared TLS/DTLS session path.

## 2. Data Model

### Peer and record state

dtls_record_arrange groups incoming DTLS 1.2 records by a cookie derived from the peer sockaddr. A peer entry tracks the current epoch and next expected 48-bit record sequence, with stored records held under an ordered epoch/sequence key. The per-peer map is bounded to 100 stored entries.

The key is formed from a 16-bit epoch and 48-bit record sequence; it represents **record ordering**, not the DTLS handshake message sequence. Handshake sequence numbers are carried inside handshake messages and serve a different purpose.

### Input and output representation

| Data | Meaning |
|---|---|
| Datagram input | Raw bytes plus peer address; may contain multiple consecutive DTLS records |
| DTLS record header | Version, declared record length, epoch, and 48-bit record sequence |
| Peer cookie | Address-derived lookup key for isolating each peer's ordering state |
| Ordered pool entry | One record's bytes indexed by combined epoch/sequence |
| Consume result | Next available record bytes, optionally with epoch and sequence returned separately |

The stored record representation is keyed by the pair `(epoch, record sequence)` within a peer-specific pool. Parsing, validation, insertion, and next-record selection are execution steps described in Behavior Model.

## 3. Behavior Model

### Expected-record decision map

```text
incoming datagram
       |
parse each complete DTLS record
       |
validate version + declared length
       |
key = peer cookie + (epoch, record sequence)
       |
insert into bounded ordered pool
       |
request next expected record
       |
       +-------------------------------+
       |               |               |
  expected exists   expected absent   older than expected
       |               |               |
 return record      wait / no next    discard as stale
       |
 advance expected epoch/sequence
       |
ChangeCipherSpec? -- yes --> next epoch, sequence reset
       |
      no
       |
advance record sequence in current epoch
```

The pool orders records that have arrived; it does not synthesize a missing record or replace handshake-flight retransmission logic.

For example, records may arrive out of order:

```text
arrival order:
  epoch 0, seq 0
  epoch 0, seq 2
  epoch 0, seq 1

consumption order:
  epoch 0, seq 0
  epoch 0, seq 1
  epoch 0, seq 2
```

The later record (sequence 2) remains buffered until the expected sequence 1 is available. This illustrates ordering within one epoch; it does not imply that a missing record can be reconstructed or that the consumer proceeds past a gap.

### Receive arrangement flow

1. Reject invalid address/input pointers or a buffer too short to contain a DTLS header.
2. Derive a cookie from the peer address. This partitions the pool so records from different peer addresses do not share sequence state.
3. Walk the datagram from the current offset. For each record, ensure a complete header is present, confirm that the version is recognized as DTLS, and ensure the declared record length stays within the input buffer.
4. Read the epoch and 48-bit record sequence and build the ordered key. Under the critical section, insert the record into that peer's pool subject to stale-record and capacity rules.
5. On consume, inspect the next expected epoch/sequence. If that record is not available, the caller cannot consume a later record as though the gap did not exist. When the expected record is returned, advance the expected position.
6. A ChangeCipherSpec transition updates the expected epoch and resets its sequence position; ordinary records advance the sequence within the current epoch.

Records older than the current expected position are treated as stale/retransmitted input. The pool provides bounded ordering of records that arrived; it does not reconstruct missing records, guarantee complete retransmission behavior, or replace DTLS handshake-flight management.

### Bounded reorder window, duplicate handling, and epoch transition

The receive pool is bounded per peer to 100 queued records. The limit is not a simple “drop everything when full” rule: the record at the exact next expected (epoch, sequence) is always admitted, even when the pool is full. Other out-of-order records are dropped while the window is full. This allows the missing record that unblocks the queue to enter without allowing arbitrary future records to grow the pool.

- **Duplicate key:** if the same peer already has a queued record with the same epoch and record sequence, the first queued copy is retained. A later duplicate does not replace it.
- **Stale key:** records older than the peer's current expected position are ignored.
- **Gap:** consume() does not skip a missing sequence. If the earliest queued record is not the expected one, it returns not_ready.
- **Epoch change:** consuming ChangeCipherSpec increments the expected epoch and resets the expected record sequence to zero. The next consume therefore looks for the first record of the new epoch.
- **Coalesced datagram:** produce() walks each complete record in the datagram, so one UDP datagram can enqueue multiple records. The peer cookie and each record's own epoch/sequence keep their ordering identity separate.

~~~text
peer A: epoch 0 / seq 0, 2, 1       peer B: epoch 0 / seq 0
             |                                  |
             v                                  v
       separate bounded pools             separate pool
             |
             v
       consume expected seq 0
             |
             v
       expected seq 1; seq 2 waits
             |
             v
       seq 1 arrives (even if window full)
             |
             v
       consume seq 1, then seq 2
             |
       ChangeCipherSpec consumed
             |
             v
       expected epoch + 1 / seq 0
~~~

These rules order records already received; they do not infer a missing record, perform handshake-flight retransmission, or merge peer state. The pool key is the DTLS record sequence, not the DTLS handshake message sequence.

### Real-code example: out-of-order DTLS records are not a TCP stream

The DTLS record arranger is used below the socket/session path, not directly by an application callback. Compare the DTLS path described in `sdk/net/basic/openssl/README.md` and the TLS/DTLS publication table in `sdk/net/basic/trial/trial-socket-composer.md`: UDP datagrams can carry records that arrive out of sequence, so records are ordered by peer, epoch, and record sequence before the handshake/session consumes the expected one.

```text
UDP datagram -> parse complete DTLS records -> key by peer + epoch + sequence
  -> bounded record pool -> request expected record
  -> deliver expected / wait for missing / discard stale
```

This is a DTLS-specific ordering aid; it does not replace retransmission or handshake-flight logic, and it should not be described as TCP-style stream reassembly.

## 4. Relationships
- `dtls_record_arrange.hpp`
- `session/dtls_record_arrange.cpp`
- `test/testcase/tls/testcase_dtls_record_arrange.cpp`
- `test/testcase/tls/testcase_construct_dtls12_1.cpp`
- `test/testcase/tls/testcase_construct_dtls12_2.cpp`
- [TLS/DTLS/QUIC overview](../README.md)
- [TLS session support](README.md)
- [DTLS record publisher](dtls_record_publisher.md)
- [Network session model](../../server/network_session.md)
### Session relationship

```text
tls_session
    |
    +-- dtls_record_arrange
    |      +-- peer-address pool
    |      +-- epoch / sequence tracking
    |      +-- reordering
    |
    +-- dtls_record_publisher
    |
    +-- QUIC session / publisher
```

The class is concerned with **receive-side ordering**. It does not construct DTLS handshake fragments; that responsibility belongs to `dtls_record_publisher`.

## 5. References
- [RFC 6347 — DTLS 1.2](https://www.rfc-editor.org/rfc/rfc6347)
- [RFC 9147 — DTLS 1.3](https://www.rfc-editor.org/rfc/rfc9147)
