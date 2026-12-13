### Developer Notes — self-signed certificate

> Source base : Revision 1149 (certificate-script instructions cross-checked)

The maintained certificate-generation workflow is under [`etc/cert/`](../../../../etc/cert/README.md). Use [`issue.sh`](../../../../etc/cert/issue.sh) rather than the historical inline recipe below; the old `test/cert/make.sh` path and fixed RSA/ECDSA commands no longer describe the current repository layout.

Run the script from the certificate directory:

```bash
cd etc/cert
./issue.sh                 # default: ECDSA P-384
./issue.sh rsa
./issue.sh mldsa65
./issue.sh slhdsa192s
./issue.sh clean           # remove generated root-/server- files and related intermediates
```

The supported argument spellings and key families are listed in [`help.md`](../../../../etc/cert/help.md). The script creates algorithm-qualified `root-<type>` and `server-<type>` files, including an encrypted intermediate server key and an unencrypted test key. It verifies the generated server certificate against the generated root certificate.

For DER conversion, use [`crt2der.sh`](../../../../etc/cert/crt2der.sh) with a `.crt` file. The generated root certificate is separate from the repository's `trust/trust.crt` bundle; regenerating test server material does not update that trust bundle.

These are local test fixtures, not production credentials or a production trust-policy recommendation.
