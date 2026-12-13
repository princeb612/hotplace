## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Source base : Revision 1149                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & behavior│
└──────────────────────────────────────────────┘
```

# Binary Stream

## 1. Role

`binary_stream` is a small builder around `binary_t` for assembling primitive binary values in a defined byte order. It is separate from `basic_stream`, whose primary purpose is formatted text output, and from protocol-specific encoders that apply a wire format's own field rules.

The current API provides endian-aware integer insertion, append, and read operations, fixed-width 24-bit and 48-bit helpers, byte-sequence insertion/append/read operations, repeated-byte operations, and chainable range erasure. It remains a primitive buffer utility rather than a protocol decoder.

## 2. Data Model

The object owns a `binary_t` buffer and an endian flag. The default is big-endian. `set_endian(false)` selects native host byte order for integer serialization helpers, while `set_endian(true)` selects big-endian conversion.

The endian setting affects integer `insert()` and `append()` operations, including the dedicated 24-bit and 48-bit helpers. It does not transform raw byte sequences or an already-encoded `binary_t`.

- `append(value)` adds an integer value at the end of the buffer.
- `insert(pos, value)` inserts an integer value at the specified offset; `pos == size()` appends by insertion at the end.
- `append24(value)` and `append48(value)` append unsigned 24-bit and 48-bit integer values.
- `insert24(pos, value)` and `insert48(pos, value)` insert unsigned 24-bit and 48-bit integer values.
- `append(const byte_t*, size)`, `append(std::string)`, and `append(binary_t)` append byte sequences.
- `insert(pos, binary_t)` inserts a byte sequence at a valid position, including the end; self-insertion is supported.
- `insert_n(pos, n, value)` inserts repeated bytes at a valid position; `append_n(n, value)` appends repeated bytes.
- `erase(pos, len)` removes a byte range at a valid position; it is chainable and leaves the buffer unchanged when the range is invalid.
- `get()` exposes the underlying buffer by reference; `size()`, `empty()`, and `clear()` provide basic state operations.
- Construction and assignment from `binary_t` are supported.
- `read(pos, value)` reads supported integral types (excluding `bool` and enums, up to 64 bits); `read24()` and `read48()` read 3-byte and 6-byte unsigned fields.
- `read(pos, n, binary_t)` replaces the output buffer with a copied byte range; `read(pos, n, byte_t*, capacity)` copies into caller storage after checking capacity and pointers.

## 3. Behavior Model

### Insert and append operations

```text
binary_stream
   ├── endian policy ───► integer byte conversion
   ├── insert(value, pos) ► insert before an existing byte
   ├── append(value) ───► append at buffer end
   ├── insert24/insert48 ► insert fixed-width integers
   ├── append24/append48 ► append fixed-width integers
   ├── append(bytes) ───► append raw byte sequences
   ├── erase(pos, len) ─► remove a byte range
   └── get() ───────────► binary_t
```

The endian flag affects integer conversion overloads. Callers should not assume that it transforms raw byte buffers already supplied by the caller.

`get()` exposes the owned `binary_t` object by reference. The reference is tied to the lifetime of the `binary_stream` instance and its contained object.

The class assembles primitive bytes only. It does not automatically add field lengths, tags, nested structure boundaries, or protocol framing.

### Insert position rules

The insertion implementations accept `pos <= size()`:

- `pos == 0` inserts before the first byte; this also works when the buffer is empty.
- `0 < pos < size()` inserts before the byte currently at that offset.
- `pos == size()` inserts at the end.
- `pos > size()` leaves the buffer unchanged.

This position condition applies to integer insertion, the 24-bit and 48-bit helpers, `binary_t` insertion, and repeated-byte insertion. Inserting the stream's own `binary_t` buffer is handled through a temporary copy so that source iterators are not invalidated during the insertion. These operations return the stream by reference, allowing chained calls.

`erase(pos, len)` accepts a range when `pos <= size()` and `len <= size() - pos`. A zero-length erase at the end is a no-op; a position or length outside the buffer leaves it unchanged. It returns the stream by reference, so fixture rewrites can keep insertion and removal in one builder chain instead of reaching through `get()` to mutate the underlying `binary_t` directly.

### Read operations and cursor behavior

The read APIs take a caller-owned `pos` cursor. A successful read advances it by the number of bytes consumed; a failed bounds/capacity/pointer check returns an error without advancing the cursor. Integer reads apply the stream's endian setting, while byte-range reads copy bytes unchanged. The `binary_t` output overload rejects using the stream's own internal buffer as the destination; the raw-pointer overload checks the caller's capacity and rejects a null destination for a non-empty read. The raw-pointer path uses `memmove`, so overlapping source/destination byte ranges are supported.

The 24-bit and 48-bit readers return the values in `uint32` and `uint64` respectively, while consuming exactly three or six bytes. As with the writer, these are field-width helpers only; they do not validate protocol-level ranges or field semantics.

### Integer byte order

The default endian setting is big-endian.

- `set_endian(true)` converts integer values to big-endian representation.
- `set_endian(false)` uses native host byte order for integer serialization.
- Raw byte sequences are appended or inserted without endian conversion.

The endian setting is a serialization policy for integer overloads; it does not reinterpret or transform an already-encoded byte buffer.

### Concrete caller path: binary parsing-table serialization

The parser's binary-table writer uses `binary_stream` to build each section before combining the sections into the final file buffer:

```cpp
binary_t bin;

// BLOCK1 - string table
{
    binary_stream bs;
    bs.set_endian(true).append(uint32(_string_index.size()));  // entries
    for (const auto& item : _string_index) {
        const auto& symbol = item.first;
        auto len = symbol.size();
        bs.append(uint16(len)).append((byte_t*)symbol.c_str(), len);  // len, char[len]
    }
    auto size = bs.size();
    bs.insert(uint64(size));  // block size

    binary_append(bin, bs.get());
}
```

The writer first appends the block's fields and then inserts the completed block size at the beginning. This works because the buffer is non-empty and the default insertion position is zero. `binary_append()` then copies the completed block into the file-level buffer.

The writer repeats this pattern for terminal, production, action, and goto tables, then constructs a file header containing the magic value, grammar revision, endian marker, CRC-32, and payload size.

The block's field order and widths are part of the parsing-table format contract; `binary_stream` itself does not know those meanings. The writer's call to `set_endian(true)` is therefore a format decision made by the consumer, not an automatic property of the builder.

Source: `sdk/io/parser/binary_parsing_table_write.cpp`, `binary_parsing_table::write()`.

## 4. Relationships

- `sdk/base/stream/binary_stream.hpp` and `sdk/base/stream/binary_stream.cpp` implement the stream.
- `sdk/base/nostd/binary.hpp` defines `binary_t` and related byte-buffer helpers.
- `sdk/base/system/endian-and-wire-integers.md` — byte-order helpers and wire-format integer context.
- [`basic_stream.md`](basic_stream.md) — text formatting rather than primitive binary assembly.
- `sdk/io/parser/binary_parsing_table_write.cpp` — production consumer that serializes the parser's binary parsing-table sections through `binary_stream`.

## 5. References

No external references are listed.
