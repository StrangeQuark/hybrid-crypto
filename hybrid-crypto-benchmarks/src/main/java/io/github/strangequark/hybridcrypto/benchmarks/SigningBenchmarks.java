package io.github.strangequark.hybridcrypto.benchmarks;

import io.github.strangequark.hybridcrypto.BouncyCastleCryptoProvider;
import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.HybridSignature;
import io.github.strangequark.hybridcrypto.HybridSigningKeyPair;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.concurrent.TimeUnit;

@BenchmarkMode({Mode.AverageTime, Mode.Throughput})
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3)
@Measurement(iterations = 5)
@Fork(2)
@State(Scope.Thread)
public class SigningBenchmarks {
    @Param({"RSA-2048", "RSA-3072", "RSA-4096", "Ed25519", "ML-DSA-65", "ML-DSA-65-ED25519"})
    public String algorithm;

    private final byte[] message = new byte[1024];
    private KeyPairGenerator generator;
    private KeyPair pair;
    private byte[] signature;
    private HybridCrypto crypto;
    private HybridSigningKeyPair hybrid;
    private HybridSignature composite;

    @Setup(Level.Trial)
    public void setup() throws GeneralSecurityException {
        if (algorithm.equals("ML-DSA-65-ED25519")) {
            crypto = HybridCrypto.builder().provider(new BouncyCastleCryptoProvider(BenchmarkAlgorithms.BC)).build();
            hybrid = crypto.generateSigningKeyPair();
            composite = crypto.sign(message, hybrid.getPrivate());
        } else {
            generator = BenchmarkAlgorithms.generator(algorithm);
            pair = generator.generateKeyPair();
            signature = signOrdinary();
        }
    }

    @TearDown(Level.Trial)
    public void tearDown() {
        if (hybrid != null) {
            hybrid.close();
        }
    }

    @Benchmark
    public void generateKeyPair(Blackhole blackhole) {
        if (crypto != null) {
            try (var generated = crypto.generateSigningKeyPair()) {
                blackhole.consume(generated);
            }
        } else {
            blackhole.consume(generator.generateKeyPair());
        }
    }

    @Benchmark
    public Object sign() throws GeneralSecurityException {
        return crypto == null ? signOrdinary() : crypto.sign(message, hybrid.getPrivate());
    }

    @Benchmark
    public boolean verify() throws GeneralSecurityException {
        if (crypto != null) {
            return crypto.verify(message, composite, hybrid.getPublic());
        }
        var verifier = BenchmarkAlgorithms.signature(algorithm);
        verifier.initVerify(pair.getPublic());
        verifier.update(message);
        return verifier.verify(signature);
    }

    private byte[] signOrdinary() throws GeneralSecurityException {
        var signer = BenchmarkAlgorithms.signature(algorithm);
        signer.initSign(pair.getPrivate());
        signer.update(message);
        return signer.sign();
    }
}
