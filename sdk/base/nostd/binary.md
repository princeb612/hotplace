## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Source base : Revision 1146                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & behavior│
└──────────────────────────────────────────────┘
```

# Binary utilities and tagged byte accumulation

## 1. Role

The binary utility headers provide two different facilities:

- `binary.hpp` appends values and byte ranges to a `binary_t` buffer.
- `binaries.hpp` defines `t_binaries<T, TAG>`, a thread-protected map of tagged byte entries that can be assembled from sequential or offset writes and consumed after enough data has arrived.

The first builds a byte sequence. The second tracks multiple named byte sequences and their assembly state.

## 2. Data Model

`binary_t` is the contiguous byte-sequence representation used by the append helpers. `t_binaries<T, TAG>` is a separate tagged accumulator whose entry layout is described below.

### `t_binaries<T, TAG>` entries

Each map entry contains:

- `tag` — caller-supplied metadata.
- `bin` — accumulated byte buffer.
- `part` — a range set tracking written intervals.
- `flags` — entry behavior flags.
- `finsize` — expected final size when `bin_set_fin` is supplied.
- `pos` — progress position used by callback-based consumption.

The map is protected by a `critical_section`. The template key `T` identifies each entry; `TAG` carries a caller-defined type of metadata.

## 3. Behavior Model

`binary_t` byte storage and `t_binaries<T, TAG>` accumulation are separate responsibilities. The former represents bytes and supports append operations; the latter tracks tagged values, fragment accumulation, and whether a complete value has been assembled. For TLS-secret-style accumulation, the lifecycle is assign complete value, append fragments, retrieve the accumulated value, then erase the entry when it is no longer needed.

### `binary_push()` and `binary_append()`

Append one byte or a value/range to the end of a `binary_t`. The no-transformer integral overload preserves the host representation of the converted integer value; protocol callers should pass an explicit transformer when the wire byte order must be fixed. Floating-point overloads first use `binary32_from_fp32()` or `binary64_from_fp64()`.

The fixed-width helpers `binary_append24()` and `binary_append48()` are named wrappers for 3-byte and 6-byte integer serialization. They accept an optional transformer just like the general `binary_append_n()` family; the caller still chooses the byte order explicitly.

### `binary_append_n()`

Reserves the requested number of bytes and writes a width-constrained representation. When the requested width is narrower than the source type, the implementation selects the corresponding portion of the transformed value; when wider, it adds padding. Verify the intended width and sign representation at the call site, especially for protocol fields.

### Practical example: make a protocol integer's byte order explicit

A protocol field must have the same byte sequence on machines with different native byte orders. The testcase demonstrates this with the value `32768` (`0x8000`):

```cpp
binary_t wire;
binary_append(wire, uint16(32768), [](uint16 v) -> uint16 { return hton16(v); });

std::string hex;
base16_encode(wire, hex);
// hex == "8000"
```

The explicit `hton16` transformer produces the network-order bytes `80 00`. Omitting the transformer uses the host representation, which can differ by platform. The hex string is only a readable view of the bytes; the protocol field itself is the two-byte `binary_t`. This example follows `test_binary2()` in `test/testcase/base/nostd/testcase_binary.cpp`.

### `assign(id, ...)`

Replaces the entry's current byte content and resets its tracked ranges. An empty input is a valid replacement and leaves an existing entry empty; the rvalue overload has the same replacement behavior. If `bin_set_fin` is set, the resulting buffer size (including zero) is recorded as the final size.

### `append(id, ...)`

Adds bytes to the current end and extends the interval map. This is appropriate for sequential fragments. Both overloads return `return_t`: accepted input, including an empty no-op, returns `success`; a null pointer with nonzero size, size overflow, or an append beyond an established final size returns `invalid_parameter`. The `binary_t` overload forwards the result from the pointer/size overload.

### `write(id, offset, ...)`

Writes at a specified offset, expands the buffer when needed, and records the written interval. This permits fragments to arrive out of order; a buffer may exist before all its ranges are present.

### `produce()`

Sequential forms mutate the entry: `bin_trunc` chooses replacement (including replacement with an empty value), otherwise bytes are appended. The non-truncating overloads propagate the `append()` result, so rejected input or a final-size violation is reported to the caller. The `bin_trunc` path still delegates to the `void` `assign()` overload and reports successful dispatch; that return value does not indicate whether the accumulated bytes are complete. Use `is_fragmented()` or `consume()` for the completeness boundary. Offset-based forms delegate to `write()` and propagate its status, including `do_nothing` for an empty/null write. `bin_trunc` applies only to sequential forms; offset-based forms use `bin_set_fin` through `write()`.

### `is_fragmented(id)`

Merges the recorded ranges and checks whether the entry covers one continuous interval from offset zero to the buffer end. If a final size was set, the assembled size must also match it. This distinguishes “some bytes are buffered” from “the full byte sequence is available.”

### `peek()` and `get()`

`peek()` copies an existing entry to caller-owned storage under the entry lock and returns `not_found` for an absent ID. The non-const `get(id)` returns a reference through map indexing, so a missing ID creates an empty entry; it does not acquire the entry lock. The const `get(id)` overload performs a lookup without inserting and returns a reference to a shared static empty buffer when the ID is absent; it also does not acquire the entry lock. Neither reference-returning overload is a synchronized snapshot. Use `peek()` when callers need checked, lock-protected copying.

### Entry transfer and secure discard

- `assign(id, binary_t&&)` takes ownership of an rvalue buffer instead of copying its bytes.
- `moveto(from, to)` transfers the complete entry, including tag, flags, ranges, and consumption position. An existing destination is replaced; the source ID is removed even when `bin_keep_entry` is set (the flag moves with the entry).
- `erase_secure(id)` overwrites the entry's active byte range through volatile byte stores before clearing or removing the entry. It is intended for sensitive buffers such as transient key-schedule material. It only covers the active bytes in this entry; callers must still account for other copies or retained representations of the same secret.

### `consume()`

The overload returning a whole `binary_t` moves the buffer out and then clears or removes the entry depending on `bin_keep_entry`. The size overload removes a prefix and reports `out_of_range` if the requested size exceeds the current buffer. The callback overload refuses fragmented entries with `more_data`, invokes the consumer with the buffer and saved position, and removes or clears the entry after successful full consumption. The callback is invoked while the entry lock is held; it must not re-enter the same `t_binaries` instance. The current TLS lightweight-session path uses `erase_secure()` when discarding selected key-schedule intermediates after handshake completion; the TLS layer decides which secrets remain necessary for later operations.

### `clear()` and concurrency

`clear()` removes all entries. Unlike most per-entry mutation methods, the current implementation does not acquire `_lock` around `_map.clear()`, so callers should avoid concurrent use with other operations unless external synchronization is provided.

### `reserve()`, tags, and enumeration

`reserve()` creates a persistent entry with a tag and the keep-entry flag. When `bin_wait_fin` is requested, every destructive `consume()` overload waits until FIN has established the final size and the received ranges cover the complete interval `[0, final_size)`; otherwise it returns `more_data`. `is_fragmented()` continues to describe byte-range completeness independently of whether FIN has arrived. `set_tag()` / `get_tag()` update or retrieve metadata. `for_each()` passes each map key and its internal entry object (tag, flags, ranges, buffer, and cursor) while the internal lock is held; it does not pass a bare `binary_t`. Avoid re-entering the same `t_binaries` object from that callback. `clear()` and the reference-returning `get()` overloads are not protected by the same per-operation lock, so they require external coordination when used concurrently.

## 4. Relationships
- [Shared types](../types.md) — defines `binary_t`.
- [Endian and wire integers](../system/endian-and-wire-integers.md) — provides the byte-order transformers and custom-width helpers.
- [IEEE-754](../system/ieee754.md) — converts native floating-point values to their bit representation.
- [Range set](range_set.md) — `t_binaries` uses a range set to track received/written spans.
- `sdk/base/system/critical_section.hpp` — protects entry mutations and metadata access.
- `sdk/base/encoding/` — encoders can consume the byte buffers produced by these helpers. The implementation is split between `binary.hpp` and `binaries.hpp`; `testcase_binary.cpp` provides source-level examples.

## 5. References

No external references are listed.
