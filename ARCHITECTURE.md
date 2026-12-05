# Architecture

The Maven reactor contains a Spring-independent core, an optional Spring Boot starter,
runnable examples, and JMH benchmarks. All operations execute in the caller's JVM.

## Cryptographic decisions

| Construction | Revision | Library policy |
| --- | --- | --- |
| X25519 and Ed25519 | RFC 7748 and RFC 8032 | Components of complete suites |
| ML-KEM-768 and ML-DSA-65 | NIST FIPS 203 and FIPS 204 | Components of complete suites |
| AES-256-GCM | NIST SP 800-38D | HPKE AEAD identifier `0x0002` |
| X-Wing | `draft-connolly-cfrg-xwing-kem-11` | Experimental, explicit opt-in |
| X-Wing HPKE | RFC 9180 base mode with X-Wing draft §5.6, HKDF-SHA256 and AES-256-GCM | Experimental, explicit opt-in |
| ML-DSA-65 with Ed25519 | RFC 10073, `id-MLDSA65-Ed25519-SHA512` | Enabled by default |

Bouncy Castle 1.87 provides the KEM, HPKE key schedule and AEAD, and composite
signer/verifier. Its X-Wing KEM source names revision 07. Revision 11 preserves
the exercised key and encapsulation formats, as checked against Appendix C.
The library uses random key generation and the seed-based import path. Provider
APIs for deterministic HPKE DeriveKeyPair are outside the supported API.

[HPKE RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html),
[X-Wing draft 11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11),
[HPKE algorithm registry](https://www.iana.org/assignments/hpke/hpke.xhtml),
[updated HPKE draft](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-hpke-06),
[post-quantum HPKE draft 05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05),
[Composite ML-DSA RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html),
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
[X25519 RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html),
[Ed25519 RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html),
[SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final),
[Bouncy Castle 1.87 release](https://www.bouncycastle.org/resources/new-release-bouncy-castle-java-1-87/).

## Provider and suite policy

`HybridCrypto` publishes one selected signature suite and at most one encryption
suite. A builder validates requested names, reserved wire IDs, sizes, and
experimental status before publishing the facade. The encryption suite extends
`KeyEncapsulationMechanism` and controls the KEM together with the reviewed
encryption construction. `SignatureSuite` takes a binding context to be passed to the
underlying scheme. `CryptoProvider` supplies complete suites, and `KeyFormat`
supports alternate key containers. Assign explicitly reviewed custom suites
IDs in `0x8000–0xffff`. Maintain their uniqueness across communicating peers.

The Bouncy Castle adapter uses BC's lightweight X-Wing and HPKE implementations.
HPKE setup uses the provider's CSPRNG. Explicit JCA provider instances select
the composite signature and both component algorithms. BC's composite
key-pair generator requires a globally registered provider named `BC`. The
adapter generates fresh component keys through the configured provider and
constructs the composite using BC's typed composite key builders. It also uses
the component key factories with their exact raw formats to avoid BC's
compatibility heuristics for older composite encodings. Signing and verification
are performed by BC's composite implementation, including RFC 10073 domain
separation and both component checks.

The built-in facade, public keys and parsed artifacts support concurrent use.
Each operation allocates fresh provider engines. Closing a private key or shared
secret serializes with taking a snapshot. An in-flight operation that obtained
its snapshot can complete. Later snapshots fail. Inputs must remain unchanged
for the duration of a call. Provider and format plugins must be thread-safe,
observe their ownership contracts, and implement the declared algorithms.

## Version 1 wire format

The envelope is a project format. All lengths are in bytes. Each object has an
8-byte prefix followed by the appropriate protocol bytes.

| Offset | Length | Field |
| --- | ---: | --- |
| 0 | 4 | ASCII `HCRY` (`48 43 52 59` hex) |
| 4 | 1 | Kind, `01` encrypted payload, `02` signature, `03` encapsulation |
| 5 | 1 | Format version, `01` |
| 6 | 2 | Big-endian suite ID, `0001` X-Wing HPKE / X-Wing, `0002` composite signature |
| 8 | variable | Body |

| Kind and suite | Body | Full envelope size |
| --- | --- | ---: |
| Encrypted payload `01 / 0001` | 1120-byte X-Wing encapsulation followed by AES-256-GCM ciphertext and its 16-byte tag | 1144 + plaintext length |
| Signature `02 / 0002` | 3309-byte ML-DSA-65 signature followed by 64-byte Ed25519 signature | 3381 |
| Encapsulation `03 / 0001` | 1120-byte X-Wing encapsulation | 1128 |

The caller supplies the entire envelope as a separately framed message or byte
array. The ciphertext body has variable size and AEAD authentication detects
alteration to its content or length. The maximum plaintext and signed message
size is 16,777,216 bytes (16 MiB). Associated data can be up to 65,536 bytes
(64 KiB) and may be empty. The maximum encrypted envelope is 16,778,360 bytes.
Encoded keys are limited to 16,384 bytes.

### Encryption interoperability

Use HPKE base mode `0x00` with IANA KEM `0x647a` (X-Wing), KDF `0x0001`
(HKDF-SHA256) and AEAD `0x0002` (AES-256-GCM). This fixes the RFC 9180 key
schedule. Supply `48 43 52 59 01 01 00 01` as HPKE `info` and the original
application bytes as HPKE AEAD `aad`. Pass the body components directly to
the peer's HPKE setup and open methods. Each invocation uses a fresh encapsulation
and a one-message context at sequence number zero. The KEM ciphertext is
1088 bytes of ML-KEM-768 ciphertext and 32 bytes of ephemeral X25519 public key.
The exact supported key inputs are generated keys and raw seeds. The X-Wing
draft and the provider's post-quantum HPKE draft implementation differ on
deterministic `DeriveKeyPair` from arbitrary input keying material. The public
API uses seed import or random key generation.

### Signature and KEM interoperability

An RFC 10073 peer uses OID `1.3.6.1.5.5.7.6.48`, the original message,
raw signature from offset 8 and RFC 10073 application context
`48 43 52 59 02 01 00 02`. The empty RFC application context and this envelope
context produce distinct signatures.

A bare X-Wing peer exchanges the encapsulation body and obtains a 32-byte KEM
secret. The bare KEM envelope header selects a supported representation under
local policy. A protocol using the bare KEM must cryptographically bind this
metadata and the transcript itself and confirm keys before accepting the
exchange.

### Key encoding

| Key | Canonical raw encoding | OID |
| --- | --- | --- |
| X-Wing public | 1184-byte ML-KEM-768 public key followed by 32-byte X25519 public key | `1.3.6.1.4.1.62253.25722` |
| X-Wing private | 32-byte X-Wing seed | same |
| Composite public | 1952-byte ML-DSA-65 public key followed by 32-byte Ed25519 public key | `1.3.6.1.5.5.7.6.48` |
| Composite private | 32-byte ML-DSA-65 seed followed by 32-byte Ed25519 seed | same |

X-Wing recipient key import checks the ML-KEM modulus and requires a canonical,
contributory X25519 public coordinate. X-Wing includes the supplied coordinate
bytes in its combiner. An alternative encoding of the same field element would
give the sender and the seed-holding recipient different secrets.

Public DER uses SubjectPublicKeyInfo over RFC 5280 with the canonical raw
octets in a BIT STRING and zero padding bits. Private DER uses the version-0
PrivateKeyInfo form of RFC 5958 with the canonical raw octets directly in the
private-key OCTET STRING. AlgorithmIdentifier parameters are absent. The
supported import profile uses exact DER with no attributes or embedded public
key. For size checks, built-in public/private DER lengths are 1240/54 for X-Wing
and 2005/83 for composite keys.

PEM uses the RFC 7468 `PUBLIC KEY` and `PRIVATE KEY` labels and canonical
padded Base64. Imports accept one block with 64-character lines except for the
last line, LF or CRLF, and an optional final newline. Applications using other
supported external variants should normalize the key through their trusted
provider to canonical DER. Raw key import requires the intended suite and
purpose to have been determined by the application. [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html),
[RFC 5958](https://www.rfc-editor.org/rfc/rfc5958.html),
[RFC 7468](https://www.rfc-editor.org/rfc/rfc7468.html).

## Compatibility and upgrades

Version 1 identifiers describe exact encodings, algorithms and cryptographic
bindings. Future incompatible representations require a new suite ID or
wire version, a configured reader and new interoperability fixtures. Public
Java API compatibility follows SemVer, with breaking changes possible in
pre-1.0 minor releases. Draft suite users should keep the original reader
available when data outlives an upgrade and explicitly migrate or re-encrypt
data under the new policy. Composite signatures can remain verifiable using
the RFC algorithm, the original message and the original format context.

## Verification

- X-Wing draft Appendix C supplies three known-answer cases for key generation,
  encapsulation and decapsulation. The NIST ACVP key-generation cases cover
  ML-KEM-768 and ML-DSA-65 and RFC 7748 and RFC 8032 provide the classical cases.
- RFC 10073 Appendix E supplies raw signatures with empty and nonempty contexts
  as well as private-key bytes for the composite suite. Both contexts are
  checked. A second fixture signs with the envelope context using the IETF
  LAMPS Python reference implementation cited by RFC 10073. Java verifies the
  fixture, and an optional live check verifies Java's signature in the Python
  implementation. This exercises reference interoperability for the selected
  suite. Interoperability with deployed PKI products remains unverified.
- A checked-in fixture generated with Go 1.26.8 `crypto/hpke` covers Go-to-Java
  X-Wing HPKE with the exact AES-256-GCM suite. The optional live Java-to-Go check
  runs in CI on Java 21. This independently exercises the HPKE key schedule, key
  import, AAD and envelope binding.
- Negative tests cover both signature components, reject alternate wire
  identifiers and malformed keys, and check AEAD failure. Seeded property tests
  exercise generated messages and valid-length AAD. Mutation fuzz tests
  exercise wire, DER and PEM parsers with valid and invalid seed inputs. Shared
  services and private keys are exercised concurrently.

[Published fixtures and reproduction instructions](hybrid-crypto-core/src/test/resources/vectors/README.md).
