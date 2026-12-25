## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 3 · Revision 1156                    │
│ Source base : Revision 1156                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```

# Network stream and protocol interpretation

## 1. Data path

The Network Session keeps transport bytes, cleartext bytes, and completed protocol units in separate queues. A protocol definition is shared; it does not hold connection-specific parser progress.

```text
socket / Network Server
        │
        ▼
network_wire_stream       raw transport bytes
        │
        ▼
TLS Adapter                Plain / OpenSSL / Trial
        │                   wire ↔ cleartext
        ▼
network_stream             accumulated cleartext input
        │
        ▼
network_protocol           shared, stateless detector/parser
        │
        ▼
protocol_stream            complete logical protocol units
        │
        ▼
consumer callback
```

The Multiplexer delivers socket events or completions around this path. It does not parse protocol messages.

## 2. Queue ownership

| Queue | Data | Boundary |
|---|---|---|
| `network_wire_stream` | Raw bytes received from or sent to the socket | Before/after the transport adapter |
| `network_stream` | Cleartext input and ordered cleartext output | Adapter-to-protocol boundary |
| `protocol_stream` | Read Queue: complete logical input units; Send Queue: typed protocol output units | Protocol-to-consumer / protocol-output boundary |

`network_session` owns these three stream objects. The same queue abstractions are used for the peer-isolated datagram processing path, where each peer has its own cleartext and completed-message queues.

## 3. Protocol registry and stateless parsing

`network_protocol_group` maps each `protocol_id()` to a shared `network_protocol` object.

- Registration retains a reference to the Protocol definition.
- Classification calls `is_kind_of()` with the accumulated input bytes.
- A successful classification returns a referenced Protocol; the caller releases that temporary reference after parsing.
- Removing a registry entry detaches the registration; it does not create or destroy per-connection parser state.
- `network_protocol::read_stream()` derives its result from the supplied input on each call. Per-connection progress belongs in the stream/session data being processed, not in the shared Protocol object.

The parse result reports:

| Field | Meaning |
|---|---|
| `state` | `ident`, `header`, `data`, `complete`, `forged`, `crash`, or `large` |
| `consumed_size` | Exact byte prefix consumed for one complete message |
| `priority` | Scheduling priority for retained input |
| `header_ready` | Header boundary notification |
| `stop_after_message` | Stop parsing after the current complete message |

## 4. Accumulation and framing

One producer event is not necessarily one protocol message. The parser sees the complete batch currently queued in the Read Queue:

```text
read A ─┐
read B ─┼──> accumulated input ──> classify ──> parse
read C ─┘                              │
                                      ├─ incomplete: retain all bytes
                                      ├─ invalid/oversized: discard queued input
                                      └─ complete: consume exact prefix
                                                     │
                              ┌──────────────────────┴─────────────┐
                              ▼                                    ▼
                     protocol_stream                    retained suffix
                     complete message                   next framing pass
```

For a complete result, `consumed_size` must be nonzero and no larger than the accumulated input. The dispatcher publishes exactly that prefix to `protocol_stream`; any suffix remains available for the next message. This supports both a message spanning several socket reads and several messages arriving in one read batch.

When the protocol group is empty, the dispatcher transfers queued cleartext input directly to `protocol_stream`. With registered protocols, it classifies the accumulated bytes and invokes the selected stateless parser. Incomplete states retain the queue; malformed, failed, or over-limit states discard the affected queued input.

## 5. Stream and datagram paths

For TCP/TLS, `network_session::consume()` first moves received wire data through the selected adapter into `network_stream`, then invokes the protocol dispatcher:

```text
network_session::consume()
       │
       ├─ wire input → Adapter → cleartext Read Queue
       │
       └─ network_protocol_dispatcher::read_once()
                    │
                    ▼
             protocol_stream
                    │
                    ▼
              consumer callback
```

Plain UDP uses the listener Session but isolates parsing by peer address. Each peer generation has its own pending datagrams, cleartext stream, and completed-message queue. A malformed peer input retires that peer's processing state rather than the shared listener.

## 6. Output path

Application output through `network_session::send()` is queued as cleartext on `network_stream`. A protocol producer may instead queue typed output units on `protocol_stream`; `network_protocol_dispatcher::write()` transfers those units to `network_stream`. The selected adapter prepares transport bytes, which are queued on `network_wire_stream` and sent in order. Partial or asynchronous sends retain the unsent suffix in the owning queue.

```text
application output
       │
       ├─ network_session::send() ───────────────┐
       │                                         │
       └─ protocol_stream Send Queue              │
                  │                              │
                  ▼                              │
       network_protocol_dispatcher::write()       │
                  │                              │
                  └──────────────────────────────┘
                                                 │
                                                 ▼
                                      network_stream Send Queue
       │
       ▼
TLS Adapter
       │
       ▼
network_wire_stream Send Queue
       │
       ▼
socket send / completion
```

The Network layer preserves queue order and transport progress; it does not construct HTTP or other application framing.

## 7. Related material

- [Network server overview](README.md) — listener, event and worker lifecycle.
- [Network server execution model](network-server-model.md) — producer/consumer orchestration.
- [Network session](network_session.md) — per-session queues and lifetime.
- [HTTP protocol stack](../http/http-protocol-stack.md) — concrete HTTP protocol layers.
- `test/testcase/net/gpt/session/testcase_network_session_protocol.cpp` — accumulated input, shared Protocol classification and exact-prefix delivery.
