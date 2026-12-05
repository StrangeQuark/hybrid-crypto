package io.github.strangequark.hybridcrypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class CompositeInteroperabilityTest {
    private static final HybridCrypto CRYPTO = HybridCrypto.builder().build();

    @Test
    void javaVerifiesTheReferenceImplementationSignature() throws Exception {
        Vectors source = Vectors.load("reference-composite");
        var signature = CRYPTO.decodeSignature(source.bytes("wire"));
        var key = CRYPTO.importSigningPublicKey(source.bytes("pk"), KeyFormats.RAW);
        assertTrue(CRYPTO.verify(source.bytes("message"), signature, key));
    }

    @Test
    @EnabledIfSystemProperty(named = "hybrid.crypto.referenceDir", matches = ".+")
    void referenceImplementationVerifiesTheJavaSignature() throws Exception {
        Vectors source = Vectors.load("reference-composite");
        String python = System.getProperty("hybrid.crypto.python", "python3");
        String reference = System.getProperty("hybrid.crypto.referenceDir");
        try (var keys = CRYPTO.generateSigningKeyPair()) {
            var hex = HexFormat.of();
            String publicKey = hex.formatHex(CRYPTO.exportSigningPublicKey(keys.getPublic(), KeyFormats.RAW));
            String wire = hex.formatHex(CRYPTO.sign(source.bytes("message"), keys.getPrivate()).encode());
            Process peer = new ProcessBuilder(python, "src/test/interop/composite.py", reference, "verify")
                    .redirectErrorStream(true).start();
            try {
                try (var input = peer.getOutputStream()) {
                    input.write((publicKey + "\n" + wire + "\n").getBytes(US_ASCII));
                }
                assertTrue(peer.waitFor(60, TimeUnit.SECONDS), "Python composite peer timed out");
                String response = new String(peer.getInputStream().readAllBytes(), US_ASCII).trim();
                assertEquals(0, peer.exitValue(), response);
                assertEquals("verified", response);
            } finally {
                peer.destroyForcibly();
            }
        }
    }
}
