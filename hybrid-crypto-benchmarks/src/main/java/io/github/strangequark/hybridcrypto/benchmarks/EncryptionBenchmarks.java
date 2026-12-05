package io.github.strangequark.hybridcrypto.benchmarks;

import io.github.strangequark.hybridcrypto.BouncyCastleCryptoProvider;
import io.github.strangequark.hybridcrypto.EncryptedPayload;
import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.HybridKeyPair;
import org.openjdk.jmh.annotations.*;

import javax.crypto.Cipher;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.concurrent.TimeUnit;

@BenchmarkMode({Mode.AverageTime, Mode.Throughput})
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3)
@Measurement(iterations = 5)
@Fork(2)
public class EncryptionBenchmarks {
    @State(Scope.Thread)
    public static class ShortMessage {
        @Param({"RSA-2048", "RSA-3072", "RSA-4096", "X-WING-HPKE"})
        public String algorithm;

        final byte[] message = new byte[32];
        KeyPair rsa;
        byte[] rsaCiphertext;
        HybridCrypto crypto;
        HybridKeyPair recipient;
        EncryptedPayload payload;

        @Setup(Level.Trial)
        public void setup() throws GeneralSecurityException {
            if (algorithm.equals("X-WING-HPKE")) {
                crypto = newCrypto();
                recipient = crypto.generateKeyPair();
                payload = crypto.encrypt(message, recipient.getPublic());
            } else {
                rsa = BenchmarkAlgorithms.generator(algorithm).generateKeyPair();
                rsaCiphertext = BenchmarkAlgorithms.oaep(Cipher.ENCRYPT_MODE, rsa.getPublic()).doFinal(message);
            }
        }

        @TearDown(Level.Trial)
        public void tearDown() {
            if (recipient != null) {
                recipient.close();
            }
        }
    }

    @State(Scope.Thread)
    public static class BulkMessage {
        @Param({"1024", "1048576"})
        public int messageBytes;

        byte[] message;
        HybridCrypto crypto;
        HybridKeyPair recipient;
        EncryptedPayload payload;

        @Setup(Level.Trial)
        public void setup() {
            message = new byte[messageBytes];
            crypto = newCrypto();
            recipient = crypto.generateKeyPair();
            payload = crypto.encrypt(message, recipient.getPublic());
        }

        @TearDown(Level.Trial)
        public void tearDown() {
            recipient.close();
        }
    }

    @Benchmark
    public Object encrypt32Bytes(ShortMessage state) throws GeneralSecurityException {
        if (state.crypto != null) {
            return state.crypto.encrypt(state.message, state.recipient.getPublic());
        }
        return BenchmarkAlgorithms.oaep(Cipher.ENCRYPT_MODE, state.rsa.getPublic()).doFinal(state.message);
    }

    @Benchmark
    public byte[] decrypt32Bytes(ShortMessage state) throws GeneralSecurityException {
        if (state.crypto != null) {
            return state.crypto.decrypt(state.payload, state.recipient.getPrivate());
        }
        return BenchmarkAlgorithms.oaep(Cipher.DECRYPT_MODE, state.rsa.getPrivate()).doFinal(state.rsaCiphertext);
    }

    @Benchmark
    public EncryptedPayload hpkeEncryptBulk(BulkMessage state) {
        return state.crypto.encrypt(state.message, state.recipient.getPublic());
    }

    @Benchmark
    public byte[] hpkeDecryptBulk(BulkMessage state) {
        return state.crypto.decrypt(state.payload, state.recipient.getPrivate());
    }

    private static HybridCrypto newCrypto() {
        return HybridCrypto.builder().provider(new BouncyCastleCryptoProvider(BenchmarkAlgorithms.BC))
                .experimentalAlgorithmsEnabled(true).build();
    }
}
