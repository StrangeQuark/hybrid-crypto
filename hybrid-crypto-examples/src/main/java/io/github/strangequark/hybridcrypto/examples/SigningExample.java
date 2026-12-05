package io.github.strangequark.hybridcrypto.examples;

import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.KeyFormats;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Demonstrates RFC 10073 composite signing and verification. */
public final class SigningExample {
    private SigningExample() {}

    public static void main(String[] args) {
        var crypto = HybridCrypto.builder().build();
        byte[] message = "example signed document".getBytes(UTF_8);
        try (var signer = crypto.generateSigningKeyPair()) {
            byte[] wire = crypto.sign(message, signer.getPrivate()).encode();
            byte[] der = crypto.exportSigningPublicKey(signer.getPublic(), KeyFormats.DER);
            var key = crypto.importSigningPublicKey(der, KeyFormats.DER);
            System.out.println("Composite signature verified: " + crypto.verify(message, crypto.decodeSignature(wire), key));
            System.out.println("SHA-256 public-key fingerprint: " + crypto.fingerprint(key));
        }
    }
}
