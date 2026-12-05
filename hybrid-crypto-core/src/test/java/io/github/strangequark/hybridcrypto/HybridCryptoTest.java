package io.github.strangequark.hybridcrypto;

import io.github.strangequark.hybridcrypto.spi.KeyFormat;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

import java.security.Security;
import java.util.Arrays;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class HybridCryptoTest {
    private static final HybridCrypto CRYPTO = HybridCrypto.builder().experimentalAlgorithmsEnabled(true).build();
    private static final byte[] MESSAGE = "test message".getBytes(US_ASCII);
    private static final byte[] AAD = "record identity".getBytes(US_ASCII);

    @Test
    void defaultIsSigningOnlyAndExplicitAlgorithmsNeverFallBack() {
        var before = Security.getProviders();
        var crypto = HybridCrypto.builder().build();
        assertEquals(Suite.ML_DSA_65_ED25519, crypto.signingSuite());
        assertTrue(crypto.encryptionSuite().isEmpty());
        assertThrows(IllegalStateException.class, crypto::generateKeyPair);
        assertThrows(IllegalStateException.class, () -> crypto.decodeEncryptedPayload(new byte[0]));
        assertThrows(IllegalStateException.class, () -> crypto.decodeEncapsulation(new byte[0]));
        assertThrows(IllegalStateException.class, () -> crypto.importPublicKey(new byte[0], KeyFormats.RAW));
        assertThrows(IllegalArgumentException.class,
                () -> HybridCrypto.builder().encryptionSuite("X-WING-HPKE").build());
        assertThrows(IllegalArgumentException.class,
                () -> new BouncyCastleCryptoProvider().encryptionSuite("X-WING-HPKE", false));
        assertThrows(IllegalArgumentException.class, () -> HybridCrypto.builder().signingSuite("Ed25519").build());
        assertThrows(IllegalArgumentException.class, () -> HybridCrypto.builder().encryptionSuite("RSA").build());
        assertTrue(HybridCrypto.builder().experimentalAlgorithmsEnabled(true).withoutEncryption()
                .build().encryptionSuite().isEmpty());
        crypto.validateCapabilities();
        assertArrayEquals(before, Security.getProviders());
    }

    @Test
    void encryptAuthenticatesAadAndBothCiphertextParts() {
        try (var keys = CRYPTO.generateKeyPair(); var wrong = CRYPTO.generateKeyPair()) {
            var sealed = CRYPTO.encrypt(MESSAGE, keys.getPublic(), AAD);
            var repeat = CRYPTO.encrypt(MESSAGE, keys.getPublic(), AAD);
            assertFalse(Arrays.equals(sealed.getEncapsulation(), repeat.getEncapsulation()));
            byte[] wire = sealed.encode();
            var decoded = CRYPTO.decodeEncryptedPayload(wire);
            wire[0] = 0;
            byte[] accessed = decoded.getCiphertext();
            accessed[0] ^= 1;
            assertArrayEquals(MESSAGE, CRYPTO.decrypt(decoded, keys.getPrivate(), AAD));
            assertThrows(CryptoException.class, () -> CRYPTO.decrypt(decoded, wrong.getPrivate(), AAD));
            assertThrows(CryptoException.class, () -> CRYPTO.decrypt(decoded, keys.getPrivate(), new byte[] {1}));
            for (int offset : new int[] {8, 8 + 1088, 8 + 1120, decoded.encode().length - 1}) {
                byte[] tampered = decoded.encode();
                tampered[offset] ^= 1;
                var payload = CRYPTO.decodeEncryptedPayload(tampered);
                var failure = assertThrows(CryptoException.class, () -> CRYPTO.decrypt(payload, keys.getPrivate(), AAD));
                assertEquals("Decryption failed", failure.getMessage());
                assertNull(failure.getCause());
            }
        }
    }

    @Test
    void bothSignatureComponentsAndEnvelopeContextMustVerify() throws Exception {
        try (var keys = CRYPTO.generateSigningKeyPair(); var wrong = CRYPTO.generateSigningKeyPair()) {
            var signature = CRYPTO.sign(MESSAGE, keys.getPrivate());
            assertTrue(CRYPTO.verify(MESSAGE, CRYPTO.decodeSignature(signature.encode()), keys.getPublic()));
            assertFalse(CRYPTO.verify(new byte[0], signature, keys.getPublic()));
            assertFalse(CRYPTO.verify(MESSAGE, signature, wrong.getPublic()));
            for (int offset : new int[] {8, 8 + 3309}) {
                byte[] tampered = signature.encode();
                tampered[offset] ^= 1;
                assertFalse(CRYPTO.verify(MESSAGE, CRYPTO.decodeSignature(tampered), keys.getPublic()));
            }
        }
        var vector = Vectors.load("rfc10073");
        var key = CRYPTO.importSigningPublicKey(vector.bytes("pk"), KeyFormats.RAW);
        var unboundSignature = CRYPTO.decodeSignature(
                Wire.encode(Wire.Kind.SIGNATURE, Suite.ML_DSA_65_ED25519, vector.bytes("s")));
        assertFalse(CRYPTO.verify("The quick brown fox jumps over the lazy dog.".getBytes(US_ASCII),
                unboundSignature, key));
    }

    @Test
    void kemLifecycleAndImplicitRejection() {
        try (var keys = CRYPTO.generateKeyPair(); var wrong = CRYPTO.generateKeyPair();
             var sender = CRYPTO.encapsulate(keys.getPublic())) {
            var enc = CRYPTO.decodeEncapsulation(sender.getEncapsulation().encode());
            byte[] expected = sender.getSharedSecret().copyBytes();
            try (var receiver = CRYPTO.decapsulate(enc, keys.getPrivate());
                 var wrongSecret = CRYPTO.decapsulate(enc, wrong.getPrivate())) {
                assertArrayEquals(expected, receiver.copyBytes());
                assertFalse(Arrays.equals(expected, wrongSecret.copyBytes()));
                byte[] tampered = enc.encode();
                tampered[8] ^= 1; // Invalid ML-KEM ciphertext of valid length.
                try (var rejected = CRYPTO.decapsulate(CRYPTO.decodeEncapsulation(tampered), keys.getPrivate())) {
                    assertFalse(Arrays.equals(expected, rejected.copyBytes()));
                }
                Arrays.fill(tampered, 8 + 1088, tampered.length, (byte) 0);
                assertThrows(CryptoException.class, () -> CRYPTO.decapsulate(
                        CRYPTO.decodeEncapsulation(tampered), keys.getPrivate()));
            } finally {
                Arrays.fill(expected, (byte) 0);
            }
            sender.getSharedSecret().destroy();
            assertTrue(sender.getSharedSecret().isDestroyed());
            assertThrows(IllegalStateException.class, sender.getSharedSecret()::copyBytes);
        }
    }

    @Test
    void keyImportsAndFingerprintsWorkAcrossFormats() {
        try (var keys = CRYPTO.generateKeyPair(); var signing = CRYPTO.generateSigningKeyPair()) {
            for (KeyFormats format : KeyFormats.values()) {
                byte[] decryption = CRYPTO.exportPrivateKey(keys.getPrivate(), format);
                byte[] signingBytes = CRYPTO.exportSigningPrivateKey(signing.getPrivate(), format);
                try (var priv = CRYPTO.importPrivateKey(decryption, format);
                     var signer = CRYPTO.importSigningPrivateKey(signingBytes, format)) {
                    var pub = CRYPTO.importPublicKey(CRYPTO.exportPublicKey(keys.getPublic(), format), format);
                    var verifier = CRYPTO.importSigningPublicKey(
                            CRYPTO.exportSigningPublicKey(signing.getPublic(), format), format);
                    assertEquals(CRYPTO.fingerprint(keys.getPublic()), CRYPTO.fingerprint(pub));
                    assertEquals(CRYPTO.fingerprint(signing.getPublic()), CRYPTO.fingerprint(verifier));
                    assertArrayEquals(MESSAGE, CRYPTO.decrypt(CRYPTO.encrypt(MESSAGE, pub), priv));
                    assertTrue(CRYPTO.verify(MESSAGE, CRYPTO.sign(MESSAGE, signer), verifier));
                } finally {
                    Arrays.fill(decryption, (byte) 0);
                    Arrays.fill(signingBytes, (byte) 0);
                }
            }
            try (var fresh = CRYPTO.generateKeyPair()) {
                assertNotEquals(CRYPTO.fingerprint(keys.getPublic()), CRYPTO.fingerprint(fresh.getPublic()));
            }
            var xwing = keys.getPrivate();
            var composite = signing.getPrivate();
            xwing.close();
            composite.destroy();
            assertTrue(xwing.isDestroyed());
            assertTrue(composite.isDestroyed());
            assertThrows(IllegalStateException.class, () -> CRYPTO.exportPrivateKey(xwing, KeyFormats.DER));
            assertThrows(IllegalStateException.class, () -> CRYPTO.sign(MESSAGE, composite));
        }
    }

    @Test
    void rejectMalformedKeysAndCrossPurposeEncodings() {
        try (var keys = CRYPTO.generateKeyPair(); var signing = CRYPTO.generateSigningKeyPair()) {
            byte[] malformed = CRYPTO.exportPublicKey(keys.getPublic(), KeyFormats.RAW);
            Arrays.fill(malformed, 1184, 1216, (byte) 0);
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.importPublicKey(malformed, KeyFormats.RAW));
            byte[] badMlKem = CRYPTO.exportPublicKey(keys.getPublic(), KeyFormats.RAW);
            badMlKem[0] = (byte) 0xff;
            badMlKem[1] = (byte) 0xff;
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.importPublicKey(badMlKem, KeyFormats.RAW));
            byte[] badEd = CRYPTO.exportSigningPublicKey(signing.getPublic(), KeyFormats.RAW);
            Arrays.fill(badEd, 1952, 1984, (byte) 0);
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.importSigningPublicKey(badEd, KeyFormats.RAW));
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.importPublicKey(
                    CRYPTO.exportSigningPublicKey(signing.getPublic(), KeyFormats.DER), KeyFormats.DER));
            byte[] der = CRYPTO.exportPublicKey(keys.getPublic(), KeyFormats.DER);
            assertThrows(IllegalArgumentException.class,
                    () -> CRYPTO.importPublicKey(Arrays.copyOf(der, der.length + 1), KeyFormats.DER));
            byte[] pem = CRYPTO.exportPublicKey(keys.getPublic(), KeyFormats.PEM);
            byte[] crlf = new String(pem, US_ASCII).replace("\n", "\r\n").getBytes(US_ASCII);
            assertEquals(CRYPTO.fingerprint(keys.getPublic()), CRYPTO.fingerprint(CRYPTO.importPublicKey(crlf, KeyFormats.PEM)));
            pem[30] = '%';
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.importPublicKey(pem, KeyFormats.PEM));
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.importPrivateKey(
                    new byte[HybridCrypto.MAX_KEY_BYTES + 1], KeyFormats.DER));
        }
    }

    @Test
    void rejectNoncanonicalRecipientCoordinatesInEveryKeyFormat() throws Exception {
        byte[] highBit = Vectors.load("xwing-1").bytes("pk");
        highBit[highBit.length - 1] |= (byte) 0x80;
        byte[] unreduced = highBit.clone();
        // 2^255 - 19 + 9, a second X25519 encoding for the base point.
        Arrays.fill(unreduced, 1184, unreduced.length, (byte) 0xff);
        unreduced[1184] = (byte) 0xf6;
        unreduced[unreduced.length - 1] = 0x7f;
        String oid = new XWingHpke().keyOid();
        for (var format : KeyFormats.values()) {
            for (byte[] raw : new byte[][] {highBit, unreduced}) {
                byte[] encoded = format.encodePublic(oid, raw);
                assertThrows(IllegalArgumentException.class, () -> CRYPTO.importPublicKey(encoded, format));
            }
        }
    }

    @Test
    void enforcesCustomKeyFormatOwnershipAndExportBounds() throws Exception {
        var format = new KeyFormat() {
            @Override public byte[] decodePrivate(String oid, int size, byte[] encoded) { return encoded; }
            @Override public byte[] encodePrivate(String oid, byte[] raw) { return raw; }
            @Override public byte[] encodePublic(String oid, byte[] raw) {
                return new byte[HybridCrypto.MAX_KEY_BYTES + 1];
            }
            @Override public byte[] decodePublic(String oid, int size, byte[] encoded) {
                throw new UnsupportedOperationException();
            }
        };
        var vector = Vectors.load("xwing-1");
        byte[] seed = vector.bytes("sk");
        assertThrows(IllegalArgumentException.class, () -> CRYPTO.importPrivateKey(seed, format));
        assertArrayEquals(vector.bytes("sk"), seed);
        try (var key = CRYPTO.importPrivateKey(seed, KeyFormats.RAW)) {
            assertThrows(CryptoException.class, () -> CRYPTO.exportPrivateKey(key, format));
            assertArrayEquals(seed, CRYPTO.exportPrivateKey(key, KeyFormats.RAW));
        }
        var publicKey = CRYPTO.importPublicKey(vector.bytes("pk"), KeyFormats.RAW);
        assertThrows(IllegalArgumentException.class, () -> CRYPTO.exportPublicKey(publicKey, format));
        var signingKey = CRYPTO.importSigningPublicKey(Vectors.load("rfc10073").bytes("pk"), KeyFormats.RAW);
        assertThrows(IllegalArgumentException.class, () -> CRYPTO.exportSigningPublicKey(signingKey, format));
    }

    @Test
    void rejectFormatAndAlgorithmSubstitution() {
        try (var keys = CRYPTO.generateKeyPair(); var signing = CRYPTO.generateSigningKeyPair()) {
            byte[] ciphertext = CRYPTO.encrypt(MESSAGE, keys.getPublic()).encode();
            byte[] signature = CRYPTO.sign(MESSAGE, signing.getPrivate()).encode();
            for (int i = 0; i < Wire.HEADER_SIZE; i++) {
                byte[] input = ciphertext.clone();
                input[i] ^= 1;
                assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeEncryptedPayload(input));
                byte[] changed = signature.clone();
                changed[i] ^= 1;
                assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeSignature(changed));
            }
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeEncryptedPayload(signature));
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeSignature(ciphertext));
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeEncapsulation(ciphertext));
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeSignature(Arrays.copyOf(signature, 3372)));
            assertThrows(IllegalArgumentException.class,
                    () -> CRYPTO.decodeSignature(Arrays.copyOf(signature, signature.length + 1)));
        }
    }

    @Test
    void acceptsSizeBoundariesAndRejectsLargerData() {
        try (var keys = CRYPTO.generateKeyPair(); var signing = CRYPTO.generateSigningKeyPair()) {
            byte[] max = new byte[HybridCrypto.MAX_MESSAGE_BYTES];
            max[max.length - 1] = 1;
            byte[] aad = new byte[HybridCrypto.MAX_AAD_BYTES];
            var payload = CRYPTO.encrypt(max, keys.getPublic(), aad);
            assertEquals(max.length + 1144, payload.encode().length);
            assertArrayEquals(max, CRYPTO.decrypt(CRYPTO.decodeEncryptedPayload(payload.encode()), keys.getPrivate(), aad));
            assertTrue(CRYPTO.verify(max, CRYPTO.sign(max, signing.getPrivate()), signing.getPublic()));
            byte[] tooLarge = Arrays.copyOf(max, max.length + 1);
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.encrypt(tooLarge, keys.getPublic()));
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.sign(tooLarge, signing.getPrivate()));
            byte[] oversizedAad = Arrays.copyOf(aad, aad.length + 1);
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.encrypt(max, keys.getPublic(), oversizedAad));
            assertThrows(IllegalArgumentException.class, () -> CRYPTO.decrypt(payload, keys.getPrivate(), oversizedAad));
            byte[] encoded = payload.encode();
            assertThrows(IllegalArgumentException.class,
                    () -> CRYPTO.decodeEncryptedPayload(Arrays.copyOf(encoded, encoded.length + 1)));
            var empty = CRYPTO.encrypt(new byte[0], keys.getPublic());
            assertEquals(0, CRYPTO.decrypt(empty, keys.getPrivate()).length);
        }
    }

    @Test
    void processesConcurrentOperationsOnTheSameKeys() throws Exception {
        var configured = HybridCrypto.builder().experimentalAlgorithmsEnabled(true)
                .provider(new BouncyCastleCryptoProvider(new BouncyCastleProvider())).build();
        try (var keys = configured.generateKeyPair(); var signing = configured.generateSigningKeyPair();
             var pool = Executors.newFixedThreadPool(6)) {
            var futures = IntStream.range(0, 32).mapToObj(i -> pool.submit(() -> {
                byte[] message = {(byte) i};
                var payload = configured.encrypt(message, keys.getPublic(), AAD);
                assertArrayEquals(message, configured.decrypt(payload, keys.getPrivate(), AAD));
                assertTrue(configured.verify(message, configured.sign(message, signing.getPrivate()), signing.getPublic()));
                return null;
            })).toList();
            for (var future : futures) {
                future.get();
            }
        }
    }
}
