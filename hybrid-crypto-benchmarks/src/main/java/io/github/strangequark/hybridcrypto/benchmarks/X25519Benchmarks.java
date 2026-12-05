package io.github.strangequark.hybridcrypto.benchmarks;

import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import javax.crypto.KeyAgreement;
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
public class X25519Benchmarks {
    private KeyPairGenerator generator;
    private KeyPair local;
    private KeyPair peer;

    @Setup(Level.Trial)
    public void setup() throws GeneralSecurityException {
        generator = BenchmarkAlgorithms.generator("X25519");
        local = generator.generateKeyPair();
        peer = generator.generateKeyPair();
    }

    @Benchmark
    public KeyPair generateKeyPair() {
        return generator.generateKeyPair();
    }

    @Benchmark
    public void agree(Blackhole blackhole) throws GeneralSecurityException {
        var agreement = KeyAgreement.getInstance("X25519", BenchmarkAlgorithms.BC);
        agreement.init(local.getPrivate());
        agreement.doPhase(peer.getPublic(), true);
        byte[] shared = agreement.generateSecret();
        blackhole.consume(shared);
        Arrays.fill(shared, (byte) 0);
    }
}
