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

# Huffman Coding

## 1. Role

`huffman_coding` provides a generic Huffman code-table facility. A caller can learn a table from sample data or import a supplied table, then encode and decode byte symbols.

HTTP/2 does not learn a table per input. `http_huffman_coding` imports the fixed code table from RFC 7541 Appendix B and is used by HPACK for literal header strings. The generic table API and the HTTP/2 wire-format rules are related, but they are not interchangeable contracts.

## 2. Data Model

### Table construction and import

The learned path counts symbol frequencies, builds a weighted binary tree, and derives a code for each leaf:

```text
sample bytes
    │
    ▼
frequency measurement
    │
    ▼
weighted Huffman tree
    │
    ▼
symbol-to-bit-string table ──► decoding trie
```

The imported path skips frequency learning and inserts caller-supplied code strings into the symbol map and decoding trie. Both `imports()` overloads preserve the fluent `huffman_coding&` return type and validate the complete input before replacing the active table. They reject empty codes, characters other than `0` and `1`, duplicate codewords, prefix collisions, and duplicate symbols in the array form. A failed import leaves the active code table and decoder state unchanged and records `errorcode_t::bad_data`; `import_status()` exposes the result of the most recent import attempt without breaking fluent use (`huff.imports(table).import_status()`). A successful import records `errorcode_t::success`. An empty table remains a valid way to clear the imported code table. The validation does not impose a minimum code length: short prefix-free tables remain importable, while `decodable()` continues to describe the decoder's existing minimum-length constraint.

The table's shortest code length is retained as a decoding property. `decodable()` means only that this minimum length is greater than four bits; it does not validate the table or an input byte sequence.

### Generic and HTTP/2 tables

- Generic tables may be learned from a sample or imported by the caller.
- The HTTP/2 table is fixed in `detail/http_huffman_codes.*` and imported by `http_huffman_coding`.
- RFC 7541 symbol codes cover byte values 0–255. The reserved EOS code is not registered as an ordinary output symbol in the current table source.

## 3. Decoding Behavior

### Generic one-shot decoder

`decode()` first checks the table's minimum code length. Unless `manual_decode` is set, a table whose shortest code is four bits or less returns `errorcode_t::ambiguous`. This avoids treating a short valid code completed by final padding as an ordinary symbol.

The decoder then scans bits through the trie. Complete symbols are emitted and the unconsumed suffix is retained in a temporary bit string. The generic decoder's legacy final-tail check requires all remaining bits to be `1`; `manual_decode` relaxes that check for callers that interpret the remaining bits themselves. The seven-bit HTTP/2 padding limit is not imposed on arbitrary imported Huffman tables.

### RFC 7541 HTTP/2 padding and EOS

RFC 7541 §5.2 requires the final padding to consist of the most significant bits of the reserved EOS code. The padding is therefore all ones and is limited to fewer than eight bits. The EOS symbol itself MUST NOT appear as a decoded string symbol.

The fixed table leaves the 30-bit EOS entry commented out, so it is not decoded as an ordinary byte. `http_huffman_coding::decode()` selects the RFC 7541 validation path, which rejects any unmatched all-ones suffix longer than seven bits. Therefore an EOS-length sequence (including the 32-bit test vector that contains the 30-bit EOS code followed by two bits) is rejected rather than accepted as padding. Generic `huffman_coding::decode()` retains its table-independent behavior.

### Chunk-aware stream decoder

`huffman_coding::decoding()` appends incoming bits to a pending string, scans complete trie matches, emits decoded symbols, and erases only the consumed prefix. The unmatched suffix remains available for the next call. This preserves codeword state when a valid code crosses input chunk boundaries.

The HTTP/2 `decoder_stream` delegates each write to the fixed-table decoder and retains pending bits in `_huffbuf`. Its `flush()` implementation rejects a pending suffix of eight or more bits and rejects any shorter suffix containing a zero bit. This check is stricter than the one-shot path with respect to padding length.

The legacy `decoder_stream::data()` accessor still calls `flush()` and discards its return value. A new public `finalize(binary_t&)` operation exposes that status, returns output only on success, retains the terminal result for repeated calls, and rejects subsequent writes with `premature_state`. Callers that need reliable terminal validation must use `finalize()` rather than `data()`.

The HTTP/2 stream path validates the unmatched suffix against the decoding trie after each input byte. A suffix that cannot reach any registered codeword is rejected during `write()`; a viable incomplete prefix remains pending across chunks. Finalization separately checks whether the remaining suffix is legal EOS-prefix padding (at most seven one-bits). The configured size check still does not account for the accumulated pending-bit string as cumulative input.

## 4. Existing Test Coverage

### Generic Huffman tests

`test/testcase/encode/testcase_huffman.cpp::test_huffman()`:

- learns a table from a fixed sample and checks the table size plus selected symbol codes;
- checks the ordinary decoder's `ambiguous` path for a table whose shortest code is too short;
- uses `manual_decode` and compares the recovered sample;
- imports the learned table into another instance and checks encoding/decoding consistency;
- checks import status, short prefix-free codes, invalid characters, empty codes, duplicate codewords, prefix collisions, duplicate array symbols, and preservation of the previous code table, encoder cache, and decoder trie after a rejected import;
- imports the RFC 7541 table and checks a valid sample round trip plus successful import status.

These checks validate malformed imported tables, verify that rejected imports preserve the previous code table and decoder state, and confirm that a later valid import clears the failure status. They do not cover malformed terminal bit strings.

### HTTP/2 stream tests

`test_huffman_stream()` writes valid sample input and encoded bytes in chunk sizes 1 through 16. The reference encoding is produced by the same `http_huffman_coding` implementation. This is useful chunk-boundary consistency coverage, but it is not an independent malformed-input oracle.

### HPACK known-answer tests

`test/testcase/net/hpack/testcase_huffman.cpp` contains six RFC 7541 known-answer strings. Each case compares encoded bytes with a fixed RFC hexadecimal vector, then decodes and compares the result with the original bytes. This independently checks the fixed code table for those valid vectors.

The focused HTTP/2 tests cover a valid three-bit padding vector, reject eight all-one padding bits and an EOS-length all-ones suffix, and exercise the same malformed values through HPACK literal decoding. HPACK failure restores the cursor, clears the output field, and leaves the dynamic table unchanged.

## 5. Review Findings and Boundaries

The following are confirmed by source inspection at Source Revision 1158:

1. **One-shot padding length:** `http_huffman_coding::decode()` selects RFC 7541 validation and rejects terminal suffixes longer than seven bits while retaining valid all-one padding of up to seven bits. The reserved 30-bit EOS sequence is rejected as an overlong suffix. Generic `huffman_coding::decode()` retains its previous table-independent tail policy.
2. **Stream error visibility:** `decoder_stream::finalize(binary_t&)` exposes the `flush()` result, returns output only on success, retains the terminal status, and rejects later writes. The legacy `data()` accessor remains available but cannot expose the finalization status.
3. **Generic table validation:** both `imports()` overloads validate non-empty binary codewords, duplicate codewords, prefix collisions, and duplicate symbols in array input before replacing the active table. `import_status()` reports success or `bad_data` while preserving the fluent return type. Short valid codes remain allowed; the decoder's existing `ambiguous` behavior is unchanged.
4. **Incremental prefix validation:** the HTTP/2 path checks the retained suffix against the trie after each input byte and rejects impossible prefixes during `write()`. Viable incomplete prefixes remain pending for the next chunk; terminal padding validation remains the responsibility of finalization.

These findings distinguish protocol-required HTTP/2 behavior from the more general Huffman API. The HTTP/2 padding restrictions must not be imposed on generic callers unless their table/API contract adopts that rule.

## 6. References

- [RFC 7541 — HPACK: Header Compression for HTTP/2](https://www.rfc-editor.org/rfc/rfc7541), §5.2 and Appendix B.
- `sdk/base/pattern/trie.hpp` — trie insertion, prefix lookup, and longest-match scanning.
- `sdk/net/http/hpack/hpack_encoder.cpp` — HPACK literal-string decoding through `http_huffman_coding::decode()`.
- `test/testcase/encode/testcase_huffman.cpp` — generic and stream-oriented encoding tests.
- `test/testcase/net/hpack/testcase_huffman.cpp` — RFC 7541 known-answer tests.
