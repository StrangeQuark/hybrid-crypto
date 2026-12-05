package io.github.strangequark.hybridcrypto;

import io.github.strangequark.hybridcrypto.spi.CryptoProvider;
import io.github.strangequark.hybridcrypto.spi.EncryptionSuite;
import io.github.strangequark.hybridcrypto.spi.KeyFormat;
import io.github.strangequark.hybridcrypto.spi.KeySuite;
import io.github.strangequark.hybridcrypto.spi.SignatureSuite;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;

/**
 * Thread-safe facade for local hybrid cryptography. Input arrays must remain unchanged for the
 * duration of a call. Each operation uses a fresh provider engine and an independent secret snapshot.
 */
public final class HybridCrypto {
    public static final int MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
    public static final int MAX_AAD_BYTES = 64 * 1024;
    public static final int MAX_KEY_BYTES = 16 * 1024;
    private static final int MAX_SUITE_FIELD_BYTES = 8192;
    private static final byte[] EMPTY = new byte[0];

    private final EncryptionSuite encryption;
    private final SignatureSuite signing;
    private final SecureRandom random = new SecureRandom();

    private HybridCrypto(EncryptionSuite encryption, SignatureSuite signing) {
        this.encryption = encryption;
        this.signing = signing;
    }

    public static Builder builder() { return new Builder(); }

    public Optional<Suite> encryptionSuite() {
        return Optional.ofNullable(encryption).map(KeySuite::suite);
    }

    public Suite signingSuite() { return signing.suite(); }

    /** Generate an ephemeral pair for each selected suite and exercise its configured provider. */
    public void validateCapabilities() {
        byte[] message = {1};
        byte[] associatedData = {2};
        byte[] changed = {0};
        try (HybridSigningKeyPair pair = generateSigningKeyPair()) {
            HybridSignature signature = sign(message, pair.getPrivate());
            if (!verify(message, signature, pair.getPublic()) || verify(changed, signature, pair.getPublic())) {
                throw new CryptoException("Signing provider capability check failed");
            }
        }
        if (encryption != null) {
            try (HybridKeyPair pair = generateKeyPair();
                 EncapsulationResult result = encapsulate(pair.getPublic());
                 SharedSecret recovered = decapsulate(result.getEncapsulation(), pair.getPrivate())) {
                byte[] expected = result.getSharedSecret().copyBytes();
                byte[] actual = recovered.copyBytes();
                try {
                    if (!MessageDigest.isEqual(expected, actual)) {
                        throw new CryptoException("Encryption provider capability check failed");
                    }
                } finally {
                    Arrays.fill(expected, (byte) 0);
                    Arrays.fill(actual, (byte) 0);
                }
                EncryptedPayload payload = encrypt(message, pair.getPublic(), associatedData);
                if (!Arrays.equals(message, decrypt(payload, pair.getPrivate(), associatedData))) {
                    throw new CryptoException("Encryption provider capability check failed");
                }
                requireDecryptionFailure(payload, pair.getPrivate(), changed);
                byte[] modified = payload.getCiphertext();
                modified[modified.length - 1] ^= 1;
                requireDecryptionFailure(new EncryptedPayload(payload.suite(), payload.getEncapsulation(), modified),
                        pair.getPrivate(), associatedData);
            }
        }
    }

    private void requireDecryptionFailure(EncryptedPayload payload, HybridPrivateKey key, byte[] associatedData) {
        try {
            wipe(decrypt(payload, key, associatedData));
        } catch (CryptoException expected) {
            return;
        }
        throw new CryptoException("Encryption provider accepted unauthenticated data");
    }

    public HybridKeyPair generateKeyPair() {
        EncryptionSuite suite = requireEncryption();
        KeySuite.KeyMaterial keys = generate(suite);
        return new HybridKeyPair(new HybridPublicKey(suite.suite(), keys.publicKey()),
                new HybridPrivateKey(suite.suite(), keys.privateKey()));
    }

    public HybridSigningKeyPair generateSigningKeyPair() {
        KeySuite.KeyMaterial keys = generate(signing);
        return new HybridSigningKeyPair(new HybridSigningPublicKey(signing.suite(), keys.publicKey()),
                new HybridSigningPrivateKey(signing.suite(), keys.privateKey()));
    }

    public EncryptedPayload encrypt(byte[] plaintext, HybridPublicKey key) {
        return encrypt(plaintext, key, EMPTY);
    }

    /** Seal one message with externally supplied associated data. */
    public EncryptedPayload encrypt(byte[] plaintext, HybridPublicKey key, byte[] associatedData) {
        EncryptionSuite suite = requireEncryption();
        requireSuite(suite, key.suite());
        limit(plaintext, MAX_MESSAGE_BYTES, "Plaintext");
        limit(associatedData, MAX_AAD_BYTES, "Associated data");
        try {
            var sealed = suite.seal(key.snapshot(), Wire.header(Wire.Kind.CIPHERTEXT, suite.suite()),
                    associatedData, plaintext);
            exact(sealed.encapsulation(), suite.encapsulationSize());
            exact(sealed.ciphertext(), plaintext.length + suite.ciphertextOverhead());
            return new EncryptedPayload(suite.suite(), sealed.encapsulation(), sealed.ciphertext());
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new CryptoException("Encryption failed");
        }
    }

    public byte[] decrypt(EncryptedPayload encrypted, HybridPrivateKey key) {
        return decrypt(encrypted, key, EMPTY);
    }

    /** Open a message after authenticating the envelope and associated data. */
    public byte[] decrypt(EncryptedPayload encrypted, HybridPrivateKey key, byte[] associatedData) {
        EncryptionSuite suite = requireEncryption();
        requireSuite(suite, key.suite());
        requireSuite(suite, encrypted.suite());
        limit(associatedData, MAX_AAD_BYTES, "Associated data");
        byte[] secret = key.snapshot();
        try {
            byte[] plaintext = suite.open(secret, Wire.header(Wire.Kind.CIPHERTEXT, suite.suite()), associatedData,
                    encrypted.getEncapsulation(), encrypted.getCiphertext());
            if (plaintext.length != encrypted.ciphertextSize() - suite.ciphertextOverhead()) {
                Arrays.fill(plaintext, (byte) 0);
                throw new CryptoException("Decryption failed");
            }
            return plaintext;
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new CryptoException("Decryption failed");
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /** Encapsulate for a KEM protocol using a recipient key dedicated to that protocol. */
    public EncapsulationResult encapsulate(HybridPublicKey key) {
        EncryptionSuite suite = requireEncryption();
        requireSuite(suite, key.suite());
        try {
            var output = suite.encapsulate(key.snapshot(), random);
            try {
                exact(output.encapsulation(), suite.encapsulationSize());
                exact(output.secret(), suite.sharedSecretSize());
                return new EncapsulationResult(new Encapsulation(suite.suite(), output.encapsulation()),
                        new SharedSecret(output.secret()));
            } catch (RuntimeException failure) {
                wipe(output.secret());
                throw failure;
            }
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new CryptoException("Encapsulation failed");
        }
    }

    /** Recover a KEM secret with a dedicated recipient key. The protocol must confirm the resulting key. */
    public SharedSecret decapsulate(Encapsulation encapsulation, HybridPrivateKey key) {
        EncryptionSuite suite = requireEncryption();
        requireSuite(suite, key.suite());
        requireSuite(suite, encapsulation.suite());
        byte[] secret = key.snapshot();
        byte[] recovered = null;
        try {
            recovered = suite.decapsulate(secret, encapsulation.getEncapsulation());
            exact(recovered, suite.sharedSecretSize());
            return new SharedSecret(recovered);
        } catch (GeneralSecurityException | RuntimeException failure) {
            wipe(recovered);
            throw new CryptoException("Decapsulation failed");
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    public HybridSignature sign(byte[] message, HybridSigningPrivateKey key) {
        requireSuite(signing, key.suite());
        limit(message, MAX_MESSAGE_BYTES, "Message");
        byte[] secret = key.snapshot();
        try {
            byte[] signature = signing.sign(secret, Wire.header(Wire.Kind.SIGNATURE, signing.suite()), message, random);
            exact(signature, signing.signatureSize());
            return new HybridSignature(signing.suite(), signature);
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new CryptoException("Signing failed");
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    public boolean verify(byte[] message, HybridSignature signature, HybridSigningPublicKey key) {
        requireSuite(signing, key.suite());
        requireSuite(signing, signature.suite());
        limit(message, MAX_MESSAGE_BYTES, "Message");
        try {
            return signing.verify(key.snapshot(), Wire.header(Wire.Kind.SIGNATURE, signing.suite()),
                    message, signature.getSignature());
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new CryptoException("Signature verification failed");
        }
    }

    public EncryptedPayload decodeEncryptedPayload(byte[] encoded) {
        EncryptionSuite suite = requireEncryption();
        int overhead = suite.encapsulationSize() + suite.ciphertextOverhead();
        Wire.validate(encoded, Wire.Kind.CIPHERTEXT, suite.suite(), overhead, overhead + MAX_MESSAGE_BYTES);
        int split = Wire.HEADER_SIZE + suite.encapsulationSize();
        return new EncryptedPayload(suite.suite(), Arrays.copyOfRange(encoded, Wire.HEADER_SIZE, split),
                Arrays.copyOfRange(encoded, split, encoded.length));
    }

    public HybridSignature decodeSignature(byte[] encoded) {
        int size = signing.signatureSize();
        Wire.validate(encoded, Wire.Kind.SIGNATURE, signing.suite(), size, size);
        return new HybridSignature(signing.suite(), Arrays.copyOfRange(encoded, Wire.HEADER_SIZE, encoded.length));
    }

    public Encapsulation decodeEncapsulation(byte[] encoded) {
        EncryptionSuite suite = requireEncryption();
        int size = suite.encapsulationSize();
        Wire.validate(encoded, Wire.Kind.ENCAPSULATION, suite.suite(), size, size);
        return new Encapsulation(suite.suite(), Arrays.copyOfRange(encoded, Wire.HEADER_SIZE, encoded.length));
    }

    public HybridPublicKey importPublicKey(byte[] encoded, KeyFormat format) {
        EncryptionSuite suite = requireEncryption();
        return new HybridPublicKey(suite.suite(), importPublic(suite, encoded, format));
    }

    public HybridPrivateKey importPrivateKey(byte[] encoded, KeyFormat format) {
        EncryptionSuite suite = requireEncryption();
        return new HybridPrivateKey(suite.suite(), importPrivate(suite, encoded, format));
    }

    public HybridSigningPublicKey importSigningPublicKey(byte[] encoded, KeyFormat format) {
        return new HybridSigningPublicKey(signing.suite(), importPublic(signing, encoded, format));
    }

    public HybridSigningPrivateKey importSigningPrivateKey(byte[] encoded, KeyFormat format) {
        return new HybridSigningPrivateKey(signing.suite(), importPrivate(signing, encoded, format));
    }

    public byte[] exportPublicKey(HybridPublicKey key, KeyFormat format) {
        EncryptionSuite selected = requireEncryption();
        requireSuite(selected, key.suite());
        return boundedEncoding(format.encodePublic(selected.keyOid(), key.snapshot()));
    }

    public byte[] exportSigningPublicKey(HybridSigningPublicKey key, KeyFormat format) {
        requireSuite(signing, key.suite());
        return boundedEncoding(format.encodePublic(signing.keyOid(), key.snapshot()));
    }

    /** Return plaintext private key bytes. The caller must protect and clear this copy. */
    public byte[] exportPrivateKey(HybridPrivateKey key, KeyFormat format) {
        EncryptionSuite selected = requireEncryption();
        requireSuite(selected, key.suite());
        return exportPrivate(selected, key, format);
    }

    /** Return plaintext private key bytes. The caller must protect and clear this copy. */
    public byte[] exportSigningPrivateKey(HybridSigningPrivateKey key, KeyFormat format) {
        requireSuite(signing, key.suite());
        return exportPrivate(signing, key, format);
    }

    /** Lowercase hexadecimal SHA-256 of canonical public-key DER. */
    public String fingerprint(HybridPublicKey key) {
        return fingerprintDer(exportPublicKey(key, KeyFormats.DER));
    }

    /** Lowercase hexadecimal SHA-256 of canonical public-key DER. */
    public String fingerprint(HybridSigningPublicKey key) {
        return fingerprintDer(exportSigningPublicKey(key, KeyFormats.DER));
    }

    private KeySuite.KeyMaterial generate(KeySuite suite) {
        KeySuite.KeyMaterial material = null;
        try {
            material = suite.generate(random);
            exact(material.publicKey(), suite.publicKeySize());
            exact(material.privateKey(), suite.privateKeySize());
            return material;
        } catch (GeneralSecurityException | RuntimeException failure) {
            if (material != null) {
                wipe(material.privateKey());
            }
            throw new CryptoException("Key generation failed");
        }
    }

    private EncryptionSuite requireEncryption() {
        if (encryption == null) {
            throw new IllegalStateException("Encryption and encapsulation require an enabled encryption suite");
        }
        return encryption;
    }

    private static byte[] importPublic(KeySuite suite, byte[] encoded, KeyFormat format) {
        limit(encoded, MAX_KEY_BYTES, "Encoded key");
        try {
            byte[] raw = format.decodePublic(suite.keyOid(), suite.publicKeySize(), encoded);
            exact(raw, suite.publicKeySize());
            suite.validatePublicKey(raw);
            return raw;
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new IllegalArgumentException("Invalid public key");
        }
    }

    private static byte[] importPrivate(KeySuite suite, byte[] encoded, KeyFormat format) {
        limit(encoded, MAX_KEY_BYTES, "Encoded key");
        byte[] raw = null;
        try {
            raw = independentSecret(format.decodePrivate(suite.keyOid(), suite.privateKeySize(), encoded), encoded);
            exact(raw, suite.privateKeySize());
            suite.validatePrivateKey(raw);
            return raw;
        } catch (GeneralSecurityException | RuntimeException failure) {
            wipe(raw);
            throw new IllegalArgumentException("Invalid private key");
        }
    }

    private static byte[] exportPrivate(KeySuite suite, SecretBytes key, KeyFormat format) {
        byte[] raw = key.snapshot();
        byte[] encoded = null;
        try {
            encoded = independentSecret(format.encodePrivate(suite.keyOid(), raw), raw);
            return boundedEncoding(encoded);
        } catch (RuntimeException failure) {
            wipe(encoded);
            throw new CryptoException("Private key export failed");
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    private static byte[] independentSecret(byte[] output, byte[] borrowed) {
        if (output == borrowed) {
            throw new IllegalArgumentException("Key format returned a borrowed secret buffer");
        }
        return output;
    }

    private static byte[] boundedEncoding(byte[] encoded) {
        limit(encoded, MAX_KEY_BYTES, "Encoded key");
        return encoded;
    }

    private static String fingerprintDer(byte[] der) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
        } catch (NoSuchAlgorithmException failure) {
            throw new CryptoException("Public key fingerprint failed");
        }
    }

    private static void requireSuite(KeySuite selected, Suite actual) {
        if (!selected.suite().equals(actual)) {
            throw new IllegalArgumentException("Suite is outside the configured policy");
        }
    }

    private static void limit(byte[] input, int max, String label) {
        if (input.length > max) {
            throw new IllegalArgumentException(label + " exceeds the configured boundary");
        }
    }

    private static void exact(byte[] input, int size) {
        if (input.length != size) {
            throw new IllegalArgumentException("Incorrect cryptographic field length");
        }
    }

    private static void wipe(byte[] secret) {
        if (secret != null) {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /** Configure one accepted suite per purpose. Builders are mutable and intended for a single thread. */
    public static final class Builder {
        private CryptoProvider provider;
        private boolean experimentalAlgorithmsEnabled;
        private boolean encryptionDisabled;
        private String encryptionName;
        private String signingName = Suite.ML_DSA_65_ED25519.name();

        private Builder() {}

        public Builder provider(CryptoProvider provider) {
            this.provider = Objects.requireNonNull(provider);
            return this;
        }

        public Builder experimentalAlgorithmsEnabled(boolean enabled) {
            experimentalAlgorithmsEnabled = enabled;
            return this;
        }

        public Builder encryptionSuite(String name) {
            encryptionName = Objects.requireNonNull(name);
            encryptionDisabled = false;
            return this;
        }

        public Builder withoutEncryption() {
            encryptionName = null;
            encryptionDisabled = true;
            return this;
        }

        public Builder signingSuite(String name) {
            signingName = Objects.requireNonNull(name);
            return this;
        }

        public HybridCrypto build() {
            CryptoProvider configured = provider == null ? new BouncyCastleCryptoProvider() : provider;
            SignatureSuite signing = configured.signatureSuite(signingName);
            validate(signing, signingName, Suite.ML_DSA_65_ED25519);
            bounded(signing.signatureSize());

            String selected = encryptionName;
            if (selected == null && experimentalAlgorithmsEnabled && !encryptionDisabled) {
                selected = Suite.X_WING_HPKE.name();
            }
            EncryptionSuite encryption = selected == null
                    ? null : configured.encryptionSuite(selected, experimentalAlgorithmsEnabled);
            if (selected != null) {
                validate(encryption, selected, Suite.X_WING_HPKE);
                bounded(encryption.encapsulationSize());
                bounded(encryption.sharedSecretSize());
                bounded(encryption.ciphertextOverhead());
            }
            return new HybridCrypto(encryption, signing);
        }

        private void validate(KeySuite implementation, String requested, Suite builtin) {
            if (implementation == null) {
                throw new IllegalArgumentException("Unsupported suite");
            }
            Suite selected = implementation.suite();
            if (!requested.equals(selected.name())
                    || ((selected.id() < 32768 || builtin.name().equals(requested)) && !builtin.equals(selected))) {
                throw new IllegalArgumentException("Provider returned an unexpected suite");
            }
            if (selected.experimental() && !experimentalAlgorithmsEnabled) {
                throw new IllegalArgumentException("Experimental suite requires explicit opt-in");
            }
            bounded(implementation.publicKeySize());
            bounded(implementation.privateKeySize());
            if (implementation.keyOid() == null || implementation.keyOid().isBlank()) {
                throw new IllegalArgumentException("Suite requires a key identifier");
            }
        }

        private static void bounded(int size) {
            if (size < 1 || size > MAX_SUITE_FIELD_BYTES) {
                throw new IllegalArgumentException("Suite has an unsupported field size");
            }
        }
    }
}
