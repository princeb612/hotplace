## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1106                    │
│ Source base : Revision 1163                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```
# Randomness, nonces and tokens Testcases

## 1. What

This directory contains test sources for the PRNG APIs in hotplace: integer values, random byte buffers, nonces, and tokens. The tests check API status, output cleanup on generation failure, encoded output shape, and the minimum requested size.

## 2. How

### Procedure: exercise the random-number API

1. Exercise the status-returning `rand32(value)` and `rand64(value)` overloads.
2. Generate a masked `uint32`, a raw byte buffer, and a `binary_t` buffer; verify successful status and output size/mask.
3. Generate Base16, Base64, and Base64URL nonces and tokens; verify encoded length, alphabet, and Base64 padding.
4. Exercise the minimum requested size and the time-prefixed `rand(..., true)` path.
5. Temporarily inject a failing random-byte provider on the current thread. Verify that byte and integer output parameters are cleared, binary output is emptied, and string-returning APIs return an empty string. The provider override is reset before continuing the crypto test suite.

These are functional API and error-path assertions, not a randomness-quality test. Checking the decoded byte count and encoded alphabet does not establish entropy, distribution, collision resistance or cryptographic suitability.

## 3. Evidence

### Source-level coverage

**1. Random 32-bit values**

~~~text
construct openssl_prng
  -> call rand32() 30 times
  -> verify successful status / optional verbose log
~~~

The status-returning overload is checked for success. The test does not compare random values against deterministic values or perform statistical assertions.

**2. Nonce generation**

~~~text
nonce(16, Base16)
  -> assert 32 hexadecimal characters
rand(16, Base16, true)
  -> assert 48 hexadecimal characters
nonce(16, Base64)
  -> assert 24 characters, trailing padding, and 16 decoded bytes
nonce(16, Base64URL)
  -> assert 22 URL-safe characters and 16 decoded bytes
nonce(1, Base16)
  -> assert the 8-byte minimum output size
~~~

The assertions cover representation and encoded length, not entropy or collision rate.

**3. Token generation**

~~~text
token(16, Base64URL)
  -> assert 22 URL-safe characters and 16 decoded bytes
rand(16, Base64URL, true)
  -> assert 33 URL-safe characters; decode the time and random segments separately
token(1, Base64URL)
  -> assert the 8-byte minimum output size
~~~

The test checks the encoding shape, not entropy quality, distribution, collision resistance, or cryptographic suitability.


### Failure-path verification

The failure case temporarily injects a thread-local random-byte provider that returns both 0 and -1. It verifies:
- raw output buffers are zeroed;
- `binary_t` output is cleared;
- integer output parameters are reset to zero;
- `rand`, `nonce`, and `token` return empty strings.

The provider override is scoped to the test thread and reset when the scope ends. This is a functional error-path test; it is not a randomness-quality or statistical test.

### Documentation and verification status

The assertions and failure-injection testcase are staged on private `source`. They require compilation and runtime verification on the user's build environment; this document update does not claim that the testcase has passed.

## 4. Relationships

- Implementation notes: `sdk/crypto/basic/backend.md`
- Parent testcase overview: `test/testcase/crypto/README.md`
- The parent testcase CMake configuration controls registration and build integration.

- Test implementation files: `test/testcase/crypto/prng/testcase_random.cpp`

## 5. References

No external references are currently listed.
