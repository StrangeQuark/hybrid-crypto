package io.github.strangequark.hybridcrypto.benchmarks;

import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import javax.crypto.KEM;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

@BenchmarkMode({Mode.AverageTime, Mode.Throughput})
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3)
@Measurement(iterations = 5)
@Fork(2)
@State(Scope.Thread)
public class KemBenchmarks {
    @Param({"ML-KEM-768", "X-WING"})
    public String algorithm;

    private KeyPairGenerator generator;
    private KeyPair key;
    private KEM kem;
    private byte[] encapsulation;

    @Setup(Level.Trial)
    public void setup() throws GeneralSecurityException {
        generator = BenchmarkAlgorithms.generator(algorithm);
        key = generator.generateKeyPair();
        kem = KEM.getInstance(algorithm, BenchmarkAlgorithms.BC);
        encapsulation = kem.newEncapsulator(key.getPublic()).encapsulate().encapsulation();
    }

    @Benchmark
    public KeyPair generateKeyPair() {
        return generator.generateKeyPair();
    }

    @Benchmark
    public KEM.Encapsulated encapsulate() throws GeneralSecurityException {
        return kem.newEncapsulator(key.getPublic()).encapsulate();
    }

    @Benchmark
    public void decapsulate(Blackhole blackhole) throws GeneralSecurityException {
        byte[] secret = kem.newDecapsulator(key.getPrivate()).decapsulate(encapsulation).getEncoded();
        blackhole.consume(secret);
        Arrays.fill(secret, (byte) 0);
    }
}
