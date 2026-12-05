package io.github.strangequark.hybridcrypto.examples;

import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.KeyFormats;

import java.security.MessageDigest;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Demonstrates local encryption, plaintext key export, and KEM output ownership. */
public final class EncryptionExample {
    private EncryptionExample() {}

    public static void main(String[] args) {
        var crypto = HybridCrypto.builder().experimentalAlgorithmsEnabled(true).build();
        byte[] message = "example document".getBytes(UTF_8);
        byte[] aad = "document:example:v1".getBytes(UTF_8);
        try (var recipient = crypto.generateKeyPair()) {
            byte[] recipientPublic = crypto.exportPublicKey(recipient.getPublic(), KeyFormats.PEM);
            var publicKey = crypto.importPublicKey(recipientPublic, KeyFormats.PEM);
            byte[] wire = crypto.encrypt(message, publicKey, aad).encode();

            byte[] privateDer = crypto.exportPrivateKey(recipient.getPrivate(), KeyFormats.DER);
            try (var privateKey = crypto.importPrivateKey(privateDer, KeyFormats.DER)) {
                byte[] recovered = crypto.decrypt(crypto.decodeEncryptedPayload(wire), privateKey, aad);
                try {
                    System.out.println("HPKE message authenticated: " + Arrays.equals(message, recovered));
                } finally {
                    Arrays.fill(recovered, (byte) 0);
                }
            } finally {
                Arrays.fill(privateDer, (byte) 0);
            }
        }

        try (var kemRecipient = crypto.generateKeyPair();
             var sender = crypto.encapsulate(kemRecipient.getPublic());
             var receiver = crypto.decapsulate(crypto.decodeEncapsulation(sender.getEncapsulation().encode()),
                     kemRecipient.getPrivate())) {
            byte[] left = sender.getSharedSecret().copyBytes();
            byte[] right = receiver.copyBytes();
            try {
                // Local demonstration. A real peer exchange needs protocol-defined key confirmation.
                System.out.println("KEM test secrets agree: " + MessageDigest.isEqual(left, right));
            } finally {
                Arrays.fill(left, (byte) 0);
                Arrays.fill(right, (byte) 0);
            }
        }
    }
}
