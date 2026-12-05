package io.github.strangequark.hybridcrypto;

import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.RepetitionInfo;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

class SerializationPropertyTest {
    private static final HybridCrypto CRYPTO = HybridCrypto.builder().experimentalAlgorithmsEnabled(true).build();

    @RepeatedTest(32)
    void generatedMessagesAndAadRoundTripAndAuthenticate(RepetitionInfo repetition) {
        var random = new Random(0x41a82L + repetition.getCurrentRepetition());
        byte[] message = bytes(random, random.nextInt(8193));
        byte[] aad = bytes(random, random.nextInt(257));
        try (var keys = CRYPTO.generateKeyPair(); var signing = CRYPTO.generateSigningKeyPair()) {
            var envelope = CRYPTO.encrypt(message, keys.getPublic(), aad);
            assertArrayEquals(message, CRYPTO.decrypt(CRYPTO.decodeEncryptedPayload(envelope.encode()), keys.getPrivate(), aad));
            var wire = CRYPTO.sign(message, signing.getPrivate()).encode();
            assertTrue(CRYPTO.verify(message, CRYPTO.decodeSignature(wire), signing.getPublic()));
            privateKeyFormatsAgree(CRYPTO.exportPrivateKey(keys.getPrivate(), KeyFormats.RAW));
        }
    }

    @Test
    void fuzzesWireAndKeyParsersWithRandomAndMutatedInputs() {
        var random = new Random(0x252b2eL);
        try (var keys = CRYPTO.generateKeyPair(); var signing = CRYPTO.generateSigningKeyPair();
             var kem = CRYPTO.encapsulate(keys.getPublic())) {
            byte[] payload = CRYPTO.encrypt(new byte[42], keys.getPublic()).encode();
            byte[] signature = CRYPTO.sign(new byte[42], signing.getPrivate()).encode();
            byte[] enc = kem.getEncapsulation().encode();
            byte[] der = CRYPTO.exportPublicKey(keys.getPublic(), KeyFormats.DER);
            byte[] pem = CRYPTO.exportSigningPublicKey(signing.getPublic(), KeyFormats.PEM);
            for (int i = 0; i < 2400; i++) {
                byte[] noise = bytes(random, random.nextInt(4600));
                assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeEncryptedPayload(noise));
                assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeSignature(noise));
                assertThrows(IllegalArgumentException.class, () -> CRYPTO.decodeEncapsulation(noise));
                checkCanonical(mutated(random, payload), input -> CRYPTO.decodeEncryptedPayload(input).encode());
                checkCanonical(mutated(random, signature), input -> CRYPTO.decodeSignature(input).encode());
                checkCanonical(mutated(random, enc), input -> CRYPTO.decodeEncapsulation(input).encode());
                checkCanonical(mutated(random, der),
                        input -> CRYPTO.exportPublicKey(CRYPTO.importPublicKey(input, KeyFormats.DER), KeyFormats.DER));
                checkCanonical(mutated(random, pem), input -> CRYPTO.exportSigningPublicKey(
                        CRYPTO.importSigningPublicKey(input, KeyFormats.PEM), KeyFormats.PEM));
            }
        }
    }

    private static void privateKeyFormatsAgree(byte[] raw) {
        try (var key = CRYPTO.importPrivateKey(raw, KeyFormats.RAW)) {
            for (var format : KeyFormats.values()) {
                byte[] exported = CRYPTO.exportPrivateKey(key, format);
                try (var target = CRYPTO.importPrivateKey(exported, format)) {
                    byte[] recovered = CRYPTO.exportPrivateKey(target, KeyFormats.RAW);
                    try {
                        assertArrayEquals(raw, recovered);
                    } finally {
                        Arrays.fill(recovered, (byte) 0);
                    }
                } finally {
                    Arrays.fill(exported, (byte) 0);
                }
            }
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    private static byte[] bytes(Random random, int length) {
        byte[] value = new byte[length];
        random.nextBytes(value);
        return value;
    }

    private static byte[] mutated(Random random, byte[] original) {
        byte[] altered = switch (random.nextInt(3)) {
            case 0 -> Arrays.copyOf(original, random.nextInt(original.length));
            case 1 -> Arrays.copyOf(original, original.length + 1 + random.nextInt(20));
            default -> original.clone();
        };
        if (altered.length > 0 && altered.length == original.length) {
            altered[random.nextInt(altered.length)] ^= (byte) (1 + random.nextInt(255));
        }
        return altered;
    }

    private static void checkCanonical(byte[] input, java.util.function.Function<byte[], byte[]> roundTrip) {
        try {
            byte[] canonical = roundTrip.apply(input);
            // RFC 7468 allows a PEM block ending directly after the closing boundary.
            if (canonical.length == input.length + 1 && canonical[canonical.length - 1] == '\n') {
                assertArrayEquals(input, Arrays.copyOf(canonical, input.length));
            } else {
                assertArrayEquals(input, canonical);
            }
        } catch (IllegalArgumentException expectedRejection) {
            assertNull(expectedRejection.getCause());
        }
    }
}
