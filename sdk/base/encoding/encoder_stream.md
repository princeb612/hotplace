## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Source base : Revision 1158                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & behavior│
└──────────────────────────────────────────────┘
```

# Encoder Stream

## 1. Role

### Introduction

`encoder_stream` provides stateful encoding when input arrives in multiple chunks or through stream-style insertion. It coordinates the encoders in this directory; it is not a separate encoding algorithm.

Supported paths include Base16, Base64, Base64URL, RFC-style Base16 encoding, and HTTP/2 Huffman coding.

## 2. Data Model

### Input, mode, and output state

- `encoding_t _encoding` selects the algorithm.
- `_buffer` accumulates textual output for Base16/Base64-family paths.
- `_bin` accumulates binary output for HTTP/2 Huffman coding.
- `encbuf_t` retains up to two pending input bytes for Base64/Base64URL.
- `bitbuf_t` accumulates Huffman code bits until a complete byte can be emitted.
- `_use_bigendian` controls the byte order used when integral values are inserted; it defaults to big-endian.
- `_maxsize` defaults to 32 KiB and is configurable with `set_maxsize()`. It limits the final encoded output size in bytes, including output expansion and bytes that pending Base64/Huffman state would emit at finalization. Set the limit before writing; lowering it does not discard output already accumulated.

The stream accepts raw bytes and common hotplace containers. Integral values are converted to bytes before being passed to the selected encoder.

## 3. Behavior Model

### Chunk processing

```text
write(data, size)
      │ validate pointer and configured size check
      ▼
switch (_encoding)
  ├── Base16 ───────────────► encode this chunk
  ├── Base16 RFC ───────────► format chunk as RFC-style hex text
  ├── Base64 / Base64URL ───► complete 3-byte groups; retain tail
  └── HTTP/2 Huffman ───────► append each symbol's code bits
                                      │
                                      ▼
                               emit each full byte
```

For Base64/Base64URL, `write()` first completes a previously retained group if enough new bytes arrive, then encodes all remaining complete three-byte groups. Zero to two trailing bytes stay in `encbuf_t`.

For HTTP/2 Huffman, each input symbol is looked up in the fixed code table. Bits are appended to `bitbuf_t`; every eight bits are moved to `_bin`.

### Finalization and retrieval

`str()` and `bin()` both call `flush()` and are terminal finalization/readout operations. The first call emits any pending Base64 tail or Huffman bits and marks the stream finalized; repeated calls return the same stored output. A subsequent `write()` returns `errorcode_t::premature_state` and leaves the stream unchanged. Call `clear()` to discard both output buffers and all pending state, reset finalization, and start a new stream. Base64 finalization encodes one- or two-byte tails using the selected Base64 alphabet's normal final form. HTTP/2 Huffman finalization pads a partial output byte with one-bits. Base16 has no pending-unit finalization.

```text
write(chunk 1..n)
       │
       ▼
 persistent state ──► projected final output <= _maxsize?
       │                         │
       │                         ├── no: reject chunk; state unchanged
       │                         └── yes: commit chunk
       ▼
 str() / bin()  ──► flush once; finalized output
       │
       ├── repeated accessor: same output
       ├── write(): premature_state
       └── clear(): discard output/state; reusable
```

### Concrete caller path: split input at arbitrary boundaries

The Base64 testcase writes the same byte sequence in chunks of varying size, then finalizes the stream to obtain the encoded result:

```cpp
encoder_stream encoder(encoding_t::encoding_base64);
return_t ret = encoder.write(sample.data(), 1);
if (errorcode_t::success == ret) {
    ret = encoder.write(sample.data() + 1, sample.size() - 1);
}
if (errorcode_t::success == ret) {
    std::string encoded = encoder.str();  // flushes the retained tail
}
```

The first write intentionally need not contain a complete three-byte Base64 group. The stream retains the incomplete suffix, completes groups as later bytes arrive, and encodes the final remainder when `str()` finalizes the stream. Each `write()` stages its state changes and checks the projected final encoded size, so an overflow returns `errorcode_t::exceed` without consuming part of the input chunk. The full chunking testcase iterates through chunk sizes 1 to 16 and compares against the one-shot encoded result. The lifecycle tests cover repeated access, write-after-finalize, clear/reuse, and output-size boundaries.

Source: `test/testcase/encode/testcase_base64.cpp`.

## 4. Relationships

- `base16.*` and `base64.*` provide the conversion routines used by the stream.
- `http_huffman_coding.*` provides the fixed protocol table and symbol-code lookup.
- `decoder_stream` is the corresponding stateful decoding layer.
- `test/testcase/encode/testcase_base16.cpp`, `testcase_base64.cpp`, and `testcase_huffman.cpp` provide source-level coverage for chunked input and finalization; this documents test intent, not execution in this documentation task.

## 5. References

No external references are listed.
