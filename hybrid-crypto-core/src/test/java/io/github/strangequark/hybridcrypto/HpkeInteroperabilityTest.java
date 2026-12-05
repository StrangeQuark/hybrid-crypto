package io.github.strangequark.hybridcrypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class HpkeInteroperabilityTest {
    private static final HybridCrypto CRYPTO = HybridCrypto.builder().experimentalAlgorithmsEnabled(true).build();

    @Test
    void javaOpensGoAes256GcmEnvelope() throws Exception {
        Vectors vector = Vectors.load("go-hpke");
        try (var key = CRYPTO.importPrivateKey(vector.bytes("sk"), KeyFormats.RAW)) {
            EncryptedPayload payload = CRYPTO.decodeEncryptedPayload(vector.bytes("wire"));
            assertArrayEquals(vector.bytes("message"), CRYPTO.decrypt(payload, key, vector.bytes("aad")));
            assertThrows(CryptoException.class, () -> CRYPTO.decrypt(payload, key));
        }
    }

    @Test
    void retainedRecipientKeyOpensExistingEnvelopeAfterRotation() throws Exception {
        Vectors vector = Vectors.load("go-hpke");
        byte[] aad = vector.bytes("aad");
        byte[] originalKey;
        try (var key = CRYPTO.importPrivateKey(vector.bytes("sk"), KeyFormats.RAW)) {
            originalKey = CRYPTO.exportPrivateKey(key, KeyFormats.DER);
        }

        var restarted = HybridCrypto.builder().experimentalAlgorithmsEnabled(true).build();
        try (var replacement = restarted.generateKeyPair();
             var retained = restarted.importPrivateKey(originalKey, KeyFormats.DER)) {
            var existing = restarted.decodeEncryptedPayload(vector.bytes("wire"));
            var fresh = restarted.decodeEncryptedPayload(
                    restarted.encrypt(vector.bytes("message"), replacement.getPublic(), aad).encode());

            assertArrayEquals(vector.bytes("message"), restarted.decrypt(existing, retained, aad));
            assertArrayEquals(vector.bytes("message"), restarted.decrypt(fresh, replacement.getPrivate(), aad));
            assertThrows(CryptoException.class, () -> restarted.decrypt(existing, replacement.getPrivate(), aad));
            assertThrows(CryptoException.class, () -> restarted.decrypt(fresh, retained, aad));
        } finally {
            java.util.Arrays.fill(originalKey, (byte) 0);
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "hybrid.crypto.goInterop", matches = "true")
    void goOpensJavaAes256GcmEnvelope() throws Exception {
        Vectors vector = Vectors.load("go-hpke");
        var key = CRYPTO.importPublicKey(vector.bytes("pk"), KeyFormats.RAW);
        byte[] encoded = CRYPTO.encrypt(vector.bytes("message"), key, vector.bytes("aad")).encode();
        Process go = new ProcessBuilder("go", "run", "src/test/interop/hpke.go", "open")
                .redirectErrorStream(true).start();
        try {
            try (var input = go.getOutputStream()) {
                input.write(HexFormat.of().formatHex(encoded).getBytes(US_ASCII));
            }
            assertTrue(go.waitFor(60, TimeUnit.SECONDS), "Go HPKE peer timed out");
            String reply = new String(go.getInputStream().readAllBytes(), US_ASCII).trim();
            assertEquals(0, go.exitValue(), reply);
            assertEquals(HexFormat.of().formatHex(vector.bytes("message")), reply);
        } finally {
            go.destroyForcibly();
        }
    }
}
