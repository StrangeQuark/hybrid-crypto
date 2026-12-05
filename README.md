# Hybrid Crypto for Java

Hybrid Crypto provides local hybrid public-key encryption, key establishment, and
digital signatures for Java 21 and 25. The standalone core has one runtime
dependency, Bouncy Castle. The Spring Boot starter adds optional auto-configuration.

| Use | Suite | Availability |
| --- | --- | --- |
| Digital signatures | ML-DSA-65 + Ed25519 with SHA-512 | Enabled by default, RFC 10073 |
| Message encryption | X-Wing HPKE base mode with HKDF-SHA256 and AES-256-GCM | Experimental opt-in |
| Key encapsulation | X-Wing, combining ML-KEM-768 and X25519 | Experimental opt-in |

Start with the [architecture and wire formats](ARCHITECTURE.md), [threat model](THREAT_MODEL.md),
and [security policy](SECURITY.md) when evaluating a deployment. This is a pre-1.0
library. The current verification covers known-answer vectors and selected
interoperability paths. Independent security audit and FIPS module validation
remain unverified.

## Maven installation

Install the snapshot locally with JDK 21 or 25 and Maven 3.9+.

```sh
mvn clean install
```

```xml
<dependency>
  <groupId>io.github.strangequark</groupId>
  <artifactId>hybrid-crypto-core</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

The source build installs the above coordinates into the local Maven repository.
See [release preparation](CONTRIBUTING.md#release-preparation) for Maven Central staging.

## Encrypt and decrypt

The full suite uses HPKE to establish an ephemeral symmetric key for each message
and authenticate the ciphertext and associated data. Provide a trusted recipient
public key and use exactly the same associated data when opening the envelope.
Associated data can carry a protocol identifier, record identifier or version and
is supplied separately from the envelope.

```java
import io.github.strangequark.hybridcrypto.HybridCrypto;
import static java.nio.charset.StandardCharsets.UTF_8;

var crypto = HybridCrypto.builder()
    .experimentalAlgorithmsEnabled(true)
    .encryptionSuite("X-WING-HPKE")
    .build();

byte[] plaintext = "A private document".getBytes(UTF_8);
byte[] aad = "documents/v1/record/842".getBytes(UTF_8);

try (var recipient = crypto.generateKeyPair()) {
    byte[] wire = crypto.encrypt(plaintext, recipient.getPublic(), aad).encode();
    byte[] decrypted = crypto.decrypt(
        crypto.decodeEncryptedPayload(wire), recipient.getPrivate(), aad);
    // Consume decrypted, then clear it if the application no longer needs it.
}
```

Omit AAD only when the application has no external metadata to authenticate.
Unauthenticated or modified ciphertext fails with a generic `CryptoException`.
Route format and authentication errors through the same application-facing failure
path when handling untrusted submissions.

## Sign and verify

The composite verifier requires both the ML-DSA and Ed25519 components to verify.
Use a trusted signing public key. A syntactically valid signature with an incorrect
message or key returns `false`.

```java
import io.github.strangequark.hybridcrypto.HybridCrypto;
import static java.nio.charset.StandardCharsets.UTF_8;

var crypto = HybridCrypto.builder().build();
byte[] statement = "approved document 842".getBytes(UTF_8);

try (var signer = crypto.generateSigningKeyPair()) {
    byte[] wire = crypto.sign(statement, signer.getPrivate()).encode();
    boolean valid = crypto.verify(statement, crypto.decodeSignature(wire), signer.getPublic());
}
```

Sign a canonical representation. Where applications share signing infrastructure,
include their own domain, message type and any replay-relevant fields in the data
they sign.

## Work with keys and KEM output

```java
import io.github.strangequark.hybridcrypto.KeyFormats;
import java.util.Arrays;

// recipient and crypto are from the encryption example
byte[] publicPem = crypto.exportPublicKey(recipient.getPublic(), KeyFormats.PEM);
var restoredPublic = crypto.importPublicKey(publicPem, KeyFormats.PEM);
String fingerprint = crypto.fingerprint(restoredPublic);

byte[] privateDer = crypto.exportPrivateKey(recipient.getPrivate(), KeyFormats.DER);
try (var restoredPrivate = crypto.importPrivateKey(privateDer, KeyFormats.DER)) {
    // Use restoredPrivate for this operation.
} finally {
    Arrays.fill(privateDer, (byte) 0);
}
```

For signing, use the parallel `exportSigningPublicKey`, `importSigningPublicKey`,
`exportSigningPrivateKey` and `importSigningPrivateKey` methods. `KeyFormats.RAW`
exchanges suite-specific bytes with a peer that already knows the algorithm
and key purpose. A fingerprint is the lowercase SHA-256 hex digest of canonical
public-key DER. Pin or validate fingerprints over a trusted channel.

```java
try (var kemRecipient = crypto.generateKeyPair();
     var sent = crypto.encapsulate(kemRecipient.getPublic())) {
    byte[] wire = sent.getEncapsulation().encode();
    try (var received = crypto.decapsulate(crypto.decodeEncapsulation(wire), kemRecipient.getPrivate())) {
        // The sender's sent.getSharedSecret() and the receiver's received are destroyable.
        // Use copyBytes() only in the key schedule defined by your protocol.
    }
}
```

Use the KEM API inside a protocol that defines key derivation, transcript binding,
peer authentication and explicit key confirmation. Valid-length invalid
encapsulations can yield a different secret through implicit rejection. Use
`encrypt` and `decrypt` for message protection. Give HPKE and any raw KEM
protocol separate recipient key pairs. Access to the raw KEM secret for an
HPKE encapsulation would allow recovery of that message's encryption key.
Keep both components of a composite signing key exclusive to that key pair.

### Key storage

Private PEM, DER, and raw exports contain plaintext key material. Store imports
and exports using your application's encryption-at-rest and authorization controls.
Clear export buffers in `finally`, close private keys and secrets promptly, and
keep private PEM in byte arrays instead of strings. Closing a container clears
the library-owned buffer. JVM, provider and application copies have separate
lifetimes.

- **Java KeyStore** — Use existing certificate or key handling for a provider
  that supports the suite's OID. Validate any PKCS#12 or BCFKS workflow with
  the exact provider and key type. Another option is to store a local AES
  wrapping key in the keystore and persist the suite's encrypted PKCS#8
  separately under application-controlled access.
- **Secret managers or Vault** — Store a protected PKCS#8 blob and a separate
  trusted key identifier, suite and rotation version. Retrieve into memory via
  the application's secret-management client and pass the decoded bytes to
  the core. Avoid embedding key material in Spring configuration, command-line
  arguments or logging.
- **Cloud KMS and HSMs** — With envelope storage, use the service to wrap the
  storage encryption key and load the decrypted key in the application when
  needed. For a non-exportable private key, confirm exact composite or X-Wing
  support and the required API. The built-in providers import software key
  bytes. A hardware-native key handle or remote signer requires a separate
  integration and security review.

## Spring Boot

Add the starter to an existing Spring Boot application. The application supplies
Spring Boot and manages its runtime version. This project builds and tests the
starter against Spring Boot 4.2.0. Applications on 3.5 need a supported
distribution for ongoing security fixes.
[Spring Boot 4.2.0 release](https://spring.io/blog/2026/11/19/spring-boot-4-2-0-available-now/),
[Spring Boot 3.5 support status](https://spring.io/blog/2026/06/25/spring-boot-3-5-16-available-now/).

```xml
<dependency>
  <groupId>io.github.strangequark</groupId>
  <artifactId>hybrid-crypto-spring-boot-starter</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

```yaml
hybrid-crypto:
  enabled: true
  experimental-algorithms-enabled: true
  register-bouncy-castle-provider: false
  encryption:
    suite: X-WING-HPKE
  signing:
    suite: ML-DSA-65-ED25519
```

```java
import io.github.strangequark.hybridcrypto.EncryptedPayload;
import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.HybridPublicKey;
import org.springframework.stereotype.Service;

@Service
public class EncryptionService {
    private final HybridCrypto crypto;

    public EncryptionService(HybridCrypto crypto) {
        this.crypto = crypto;
    }

    public EncryptedPayload encrypt(byte[] data, HybridPublicKey key, byte[] aad) {
        return crypto.encrypt(data, key, aad);
    }
}
```

The default setup enables signing. Setting `encryption.suite: X-WING-HPKE`
while experimental algorithms are disabled fails startup. With experimental
algorithms enabled and no explicit encryption suite, the default is
`X-WING-HPKE`. Set `encryption.suite: NONE` to keep a signing-only configuration.
Use `enabled: false` to disable auto-configuration, supply a `HybridCrypto` bean
to control the service, or supply a `CryptoProvider` bean for suite resolution.

At startup, the starter exercises each configured suite with transient keys.
It verifies a signature against the original and an altered message. When
encryption is enabled it also checks KEM agreement, plaintext recovery, and
rejection of altered ciphertext and associated data.
Explicitly setting `register-bouncy-castle-provider: true` appends the built-in
BC provider to the JVM list after validation. It preserves an existing matching
provider and rejects conflicting names and custom-provider combinations. The
default uses provider instances directly.

## Migrate from RSA

1. Inventory RSA-OAEP, legacy RSA encryption, RSA-PSS, PKCS#1 signatures, and
   protocol-level RSA use separately. For payload encryption, evaluate the
   X-Wing HPKE mode and its draft stability. For signatures, evaluate RFC 10073
   and the recipient's verifier support.
2. Generate new keys. Distribute public keys with authenticated key IDs and
   explicit suite/version metadata. Store legacy and hybrid private keys under
   separate identifiers. A transport protocol such as TLS requires its own
   negotiated migration.
3. Write new records with the chosen suite. During migration, route legacy
   reads through existing RSA code by trusted version or a separately bound
   protocol field. Failed hybrid operations must remain failures.
4. Re-encrypt historical records where the original RSA key and authenticated
   source material are available. Keep legacy verification only for the lifetime
   of signatures subject to an explicit legacy policy.

ML-KEM establishes a shared secret from a fixed-size encapsulation. Use HPKE
for application messages and a signature suite for authenticity. Against
harvest-now-decrypt-later collection, a sound X-Wing exchange still requires
an attacker who later defeats X25519 to overcome the ML-KEM component and the
construction's security assumptions. Previously harvested RSA ciphertext stays
subject to the original RSA protection.

## Run examples and benchmarks

```sh
mvn clean verify
examples_cp='hybrid-crypto-examples/target/classes:hybrid-crypto-examples/target/dependency/*'
java -cp "$examples_cp" io.github.strangequark.hybridcrypto.examples.EncryptionExample
java -cp "$examples_cp" io.github.strangequark.hybridcrypto.examples.SigningExample
```

See the [benchmark instructions](hybrid-crypto-benchmarks/README.md) for workload
definitions, latency, throughput, allocation and encoding sizes. See
[contribution guidelines](CONTRIBUTING.md) for verification, build reproducibility
and publication.

Licensed under [Apache 2.0](LICENSE).
