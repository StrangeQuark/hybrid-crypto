# Test vectors

All fixture keys here are public test material. The fixtures record hexadecimal
octets, with the published numeric data copied into Java properties.

- `xwing-1.properties` through `xwing-3.properties` are the three key seed,
  public key, encapsulation seed, encapsulation and shared secret cases from
  [draft-connolly-cfrg-xwing-kem-11 Appendix C](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#appendix-C).
- `rfc10073.properties` holds the raw and PKCS#8 private key, raw public key and
  both signatures for `id-MLDSA65-Ed25519-SHA512` from
  [RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E).
- `reference-composite.properties` contains a signature generated using the
  envelope context and the [RFC 10073 Python reference at f0627ab](https://github.com/lamps-wg/draft-composite-sigs/tree/f0627ab/src).
  Run `python3 hybrid-crypto-core/src/test/interop/composite.py /path/to/reference/src sign`
  with the reference's Python dependencies installed to generate a replacement.
  The reference generates a fresh public test key each time.
- `acvp-ml-kem-768.properties` and `acvp-ml-dsa-65.properties` are key generation
  cases from [NIST ACVP Server at 975de31](https://github.com/usnistgov/ACVP-Server/tree/975de31/gen-val/json-files).
  Each file records the test group and case IDs.
- `go-hpke.properties` comes from Go 1.26.8 standard-library `crypto/hpke` with
  X-Wing, HKDF-SHA256 and AES-256-GCM. From the repository root, regenerate
  with `go run hybrid-crypto-core/src/test/interop/hpke.go seal`. Go uses fresh
  encapsulation randomness, so the emitted envelope will differ on each run.
  The matching test decrypts the checked-in fixture. With the system property
  `hybrid.crypto.goInterop=true`, a separate test invokes the same Go peer to
  open a fresh Java-produced envelope.

The [IETF Trust legal provisions](https://trustee.ietf.org/license-info/) apply
to the originating IETF texts and their test data.
