## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Source base : Revision 1132                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & behavior│
└──────────────────────────────────────────────┘
```

# Binary Stream

## 1. Role

`binary_stream` is a small reader/writer around `binary_t` for assembling and consuming primitive binary values in a defined byte order. It is separate from `basic_stream`, whose primary purpose is formatted text output, and from protocol-specific encoders that apply a wire format's own field rules.

## 2. Data Model

The object owns a `binary_t` buffer and an endian flag. The default is big-endian. `set_endian(false)` leaves integer values in native host byte order, while `set_endian(true)` converts them to big-endian; this setting affects integer `insert()` and `append()` operations, not raw byte sequences or an already-encoded `binary_t`.

- `append(value)` adds a value at the end of the buffer.
- `read(pos, value)` decodes a fixed-width integer at the caller-owned cursor and advances the cursor only after a successful read.
- `read24(pos, value)` and `read48(pos, value)` decode unsigned 24-bit and 48-bit integers with the same cursor and endian rules.
- `read(pos, n, binary_t&)` and `read(pos, n, byte_t*, size)` copy a requested byte range into caller-owned storage.
- `insert(pos, value)` inserts a value at an offset from zero through `size()` inclusive; offsets beyond the end are no-ops.
- Templated integer reads cover signed and unsigned 8-, 16-, 32-, and 64-bit values; dedicated `read24()` and `read48()` overloads cover unsigned 24-bit and 48-bit values.
- Byte pointers, `std::string`, and `binary_t` can be appended as byte sequences; `binary_t` can also be inserted.
- `get()` exposes the underlying buffer by reference; `size()`, `empty()`, and `clear()` provide basic state operations.



## 3. Behavior Model

### Insert and append operations

```text
binary_stream
   ├── endian policy ───► integer byte conversion
   ├── insert(pos, value) ► insert at buffer offset
   ├── append(value) ───► append at buffer end
   ├── read(pos, value) ─► decode integer and advance cursor
   ├── read24/read48 ─────► decode 24-/48-bit integer and advance cursor
   ├── read(pos, n, dst) ► copy byte range and advance cursor
   └── get() ───────────► binary_t
```

- The stream's endian flag affects integer conversion overloads; callers should not assume it transforms raw byte buffers already supplied by the caller.
- `get()` exposes the owned `binary_t` object by reference, so the reference is tied to the lifetime of the `binary_stream` instance and its contained object.
- The class reads and assembles primitive bytes only. It does not automatically add field lengths, tags, nested structure boundaries, or protocol framing.

### Insert operations

The insert overloads accept offsets in the inclusive range `[0, size()]`:

- `pos == 0` inserts at the beginning, including when the stream is empty.
- `0 < pos < size()` inserts before the byte currently at that offset.
- `pos == size()` inserts at the end, equivalent to appending the inserted bytes.
- `pos > size()` is ignored and leaves the stream unchanged, matching the existing chainable `binary_stream&` API.
- Integer insertion follows the configured endian policy. Raw `binary_t` insertion copies bytes without conversion.
- `insert24(pos, value)`, `insert48(pos, value)`, and `insert_n(pos, n, value)` follow the same offset rules.
- Inserting `get()` back into the same stream takes a stable copy before modifying the underlying buffer.

### Read operations

The read cursor belongs to the caller and is passed by reference. The stream itself remains unchanged by reads. Integer reads, including `read24()` and `read48()`, use the configured endian policy; raw byte reads do not perform endian conversion.

- Before copying, each operation verifies that `pos <= size()` and that the requested length is no greater than `size() - pos`. This avoids overflow from checking `pos + length`.
- A successful read copies/decodes the requested value and advances `pos` by exactly the consumed length. `read24()` consumes three bytes into a `uint32`; `read48()` consumes six bytes into a `uint64`.
- A failed read returns a severe error and leaves `pos` and the output value/buffer unchanged. Reading a `binary_t` back into the stream's own `get()` buffer is rejected with `invalid_parameter`.
- For caller-provided byte storage, `n > size` returns `insufficient_buffer`; a null destination for a nonzero request returns `invalid_pointer`.
- An empty read at `pos == size()` succeeds and leaves the cursor unchanged.

Example:

```cpp
binary_stream stream;
stream.set_endian(true).append(static_cast<uint32>(0x12345678)).insert(0, static_cast<uint16>(4));

size_t pos = 0;
uint16 len = 0;
uint32 data = 0;
stream.read(pos, len);
stream.read(pos, data);
// len == 4, data == 0x12345678
```

### Concrete caller path: binary parsing-table serialization

The parser's binary-table writer uses `binary_stream` to build each section before combining the sections into the final file buffer:

```cpp
binary_t bin;

// BLOCK1 - string table
{
    binary_stream bs;
    bs.set_endian(true).append(uint32(_string_index.size()));
    for (const auto& item : _string_index) {
        const auto& symbol = item.first;
        auto len = symbol.size();
        bs.append(uint16(len)).append(
            reinterpret_cast<const byte_t*>(symbol.c_str()), len);
    }

    auto size = bs.size();
    bs.insert(0, uint64(size));
    binary_append(bin, bs.get());
}
```

This illustrates the intended division of responsibilities: `binary_stream` appends primitive fields in the selected byte order and inserts the completed block's size at offset zero; `binary_append()` then copies the completed block into the file-level buffer. The writer repeats this pattern for terminal, production, action, and goto tables, then inserts a file header containing the magic value, grammar revision, endian marker, CRC-32, and payload size.

The block's field order and widths are part of the parsing-table format contract; `binary_stream` itself does not know those meanings. The writer's call to `set_endian(true)` is therefore a format decision made by the consumer, not an automatic property of the builder.

Source: `sdk/io/parser/binary_parsing_table_write.cpp`, `binary_parsing_table::write()`.

## 4. Relationships

- `sdk/base/stream/binary_stream.hpp` implements the stream; `sdk/base/nostd/binary.hpp` defines `binary_t` and related byte-buffer helpers.
- `sdk/base/system/endian-and-wire-integers.md` — byte-order helpers and wire-format integer context.
- [`basic_stream.md`](basic_stream.md) — text formatting rather than primitive binary assembly.
- `sdk/io/parser/binary_parsing_table_write.cpp` — production consumer that serializes the parser's binary parsing-table sections through `binary_stream`.
- `test/testcase/base/stream/testcase_stream.cpp` — direct `binary_stream` read/write tests; `testcase_bufferio.cpp` covers the separate context-backed buffer I/O API.

## 5. References

No external references are listed.
