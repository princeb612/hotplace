# COSE Partial IV: Nonce Construction Boundary

## Source Baseline

- Source revision: 1149
- Source base : Revision 1149
- Review question: does the current COSE Partial IV handling follow the
  context-IV construction described by RFC 8152 §3.1 in the encryption and
  MAC paths?

## 1. Protocol Model

The COSE Partial IV is not itself the complete message IV. The protocol model
left-pads the Partial IV to the context-IV length and XORs the padded value
with the context IV:

```text
context IV ─────────────────────────┐
                                    XOR → message IV
Partial IV → left-pad to IV length ┘
```

The distinction matters because a Partial IV is an input to nonce
construction, not a replacement for the context IV.

## 2. Current Encryption Path

In `sdk/crypto/cose/cbor_object_signing_encryption_crypt.cpp`,
`cbor_object_signing_encryption::docrypt()`:

1. Reads the Partial IV from the unprotected header.
2. Pads it to the selected IV length with `binary_load()`.
3. Combines the bytes with the context IV using bitwise OR:

```cpp
for (size_t i = 0; i < ivsize; i++) {
    iv[i] |= aligned_partial_iv[i];
}
```

The nearby source comment describes XOR, but the executable operation is
OR. This differs from the RFC 8152 §3.1 construction.

## 3. Current MAC Path

In `sdk/crypto/cose/cbor_object_signing_encryption_mac.cpp`,
`cbor_object_signing_encryption::domac()` locates the Partial IV and enters
the corresponding conditional block. The code that would pad the Partial IV
and XOR it with the context IV is commented out. The path still sets the
`debug_partial_iv` flag.

Consequently, the current MAC implementation does not perform the
context-IV/Partial-IV combination in that block. The exact protocol
requirement should be evaluated against the specific COSE MAC algorithm and
message context; the debug flag alone is not evidence that nonce construction
occurred.

## 4. Test Material and Evidence Boundary

The source tree contains the RFC 8152 C.4.2 encrypted-message example with a
Partial IV in `test/testcase/cose/testcase_rfc8152.cpp`. The COSE example
test path also reports the `debug_partial_iv` flag when set.

This is useful study material, but source presence does not establish that the
current encryption operation implements XOR semantics, and this review did
not execute the testcase. The source discrepancy should be addressed with a
focused test that distinguishes XOR from OR for overlapping bit patterns and
covers the relevant MAC path separately.

## 5. Review Disposition

This is a source-backed implementation discrepancy, not a lifecycle
statement about a tracked GitHub issue. No source correction or testcase
change was made in this documentation pass.

## 6. Source Anchors

- `sdk/crypto/cose/cbor_object_signing_encryption_crypt.cpp`
- `sdk/crypto/cose/cbor_object_signing_encryption_mac.cpp`
- `test/testcase/cose/testcase_rfc8152.cpp`
- `test/testcase/cose/testvector_cose_examples.cpp`
- [COSE / JOSE study](../docs/cose_jose/README.md)
