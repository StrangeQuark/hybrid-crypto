package io.github.strangequark.hybridcrypto.benchmarks;

import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.KeyFormats;

import javax.crypto.Cipher;
import javax.crypto.KEM;
import java.security.KeyPair;
import java.util.Arrays;

/** Measures encoding sizes separately from timed JMH operations. */
public final class ArtifactSizes {
    private ArtifactSizes() {}

    public static void main(String[] args) throws Exception {
        System.out.println("operation,suite,public_der,private_der,encapsulation,ciphertext_overhead,signature,wire_signature");
        byte[] message = new byte[32];
        for (String algorithm : new String[] {"RSA-2048", "RSA-3072", "RSA-4096", "Ed25519", "ML-DSA-65"}) {
            KeyPair pair = BenchmarkAlgorithms.generator(algorithm).generateKeyPair();
            var signer = BenchmarkAlgorithms.signature(algorithm);
            signer.initSign(pair.getPrivate());
            signer.update(message);
            int publicSize = pair.getPublic().getEncoded().length;
            int privateSize = secretSize(pair.getPrivate().getEncoded());
            row("sign", algorithm, publicSize, privateSize, "", "", signer.sign().length, "");
            if (algorithm.startsWith("RSA-")) {
                byte[] encrypted = BenchmarkAlgorithms.oaep(Cipher.ENCRYPT_MODE, pair.getPublic()).doFinal(message);
                row("encrypt", algorithm, publicSize, privateSize, "", encrypted.length - message.length, "", "");
            }
        }
        for (String algorithm : new String[] {"X25519", "ML-KEM-768", "X-WING"}) {
            KeyPair pair = BenchmarkAlgorithms.generator(algorithm).generateKeyPair();
            int publicSize = pair.getPublic().getEncoded().length;
            int privateSize = secretSize(pair.getPrivate().getEncoded());
            if (algorithm.equals("X25519")) {
                row("agree", algorithm, publicSize, privateSize, "", "", "", "");
            } else {
                KEM kem = KEM.getInstance(algorithm, BenchmarkAlgorithms.BC);
                row("encapsulate", algorithm, publicSize, privateSize,
                        kem.newEncapsulator(pair.getPublic()).encapsulationSize(), "", "", "");
            }
        }
        var crypto = HybridCrypto.builder().experimentalAlgorithmsEnabled(true).build();
        try (var keys = crypto.generateKeyPair(); var signing = crypto.generateSigningKeyPair()) {
            var encrypted = crypto.encrypt(message, keys.getPublic());
            row("encrypt", "X-WING-HPKE", crypto.exportPublicKey(keys.getPublic(), KeyFormats.DER).length,
                    secretSize(crypto.exportPrivateKey(keys.getPrivate(), KeyFormats.DER)),
                    encrypted.getEncapsulation().length, encrypted.encode().length - message.length, "", "");
            var signature = crypto.sign(message, signing.getPrivate());
            row("sign", "ML-DSA-65-ED25519",
                    crypto.exportSigningPublicKey(signing.getPublic(), KeyFormats.DER).length,
                    secretSize(crypto.exportSigningPrivateKey(signing.getPrivate(), KeyFormats.DER)), "", "",
                    signature.getSignature().length, signature.encode().length);
        }
    }

    private static int secretSize(byte[] encoding) {
        int size = encoding.length;
        Arrays.fill(encoding, (byte) 0);
        return size;
    }

    private static void row(String purpose, String suite, int publicDer, int privateDer,
                            Object encapsulation, Object overhead, Object signature, Object wireSignature) {
        System.out.printf("%s,%s,%d,%d,%s,%s,%s,%s%n", purpose, suite, publicDer, privateDer,
                encapsulation, overhead, signature, wireSignature);
    }
}
