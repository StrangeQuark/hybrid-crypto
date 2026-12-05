# Cryptographic benchmarks

Build with JDK 21 or 25. The Maven module runs JMH 1.37 with original dependency
jars on the classpath. This preserves Bouncy Castle's jar signatures.

```sh
mvn -pl hybrid-crypto-benchmarks -am clean package
benchmark_cp='hybrid-crypto-benchmarks/target/classes:hybrid-crypto-benchmarks/target/dependency/*'

java -cp "$benchmark_cp" org.openjdk.jmh.Main -l
java -cp "$benchmark_cp" org.openjdk.jmh.Main '.*Benchmarks.*' \
    -bm avgt -tu us -prof gc -rf json -rff hybrid-crypto-benchmarks/target/latency.json
java -cp "$benchmark_cp" org.openjdk.jmh.Main '.*Benchmarks.*' \
    -bm thrpt -tu s -prof gc -rf json -rff hybrid-crypto-benchmarks/target/throughput.json
java -cp "$benchmark_cp" io.github.strangequark.hybridcrypto.benchmarks.ArtifactSizes
```

Report the JDK build, provider version, CPU and OS, heap settings, thread count,
power settings, warmup, measurement, forks and exact commands with any results.
Average-time scores report microseconds per operation, throughput reports
operations per second, and the JMH GC profiler reports normalized allocation
in bytes per operation. Use JMH's reported uncertainties with the raw JSON.
For narrow comparisons, specify a benchmark filter and matching parameters.

| Benchmark | Workload |
| --- | --- |
| `SigningBenchmarks` | Key generation and sign/verify of a 1024-byte message. RSA-2048, -3072 and -4096 use PSS with SHA-256, MGF1-SHA256 and 32-byte salt. The other cases use Ed25519, ML-DSA-65, and the public composite API. |
| `KemBenchmarks` | Key generation, encapsulation and decapsulation for standalone ML-KEM-768 and X-Wing via the same BC JCA KEM interface. |
| `X25519Benchmarks` | X25519 key generation and one peer's static-key agreement operation. |
| `EncryptionBenchmarks` | RSA-OAEP and X-Wing HPKE encrypt and decrypt the same 32-byte input. OAEP uses SHA-256 and MGF1-SHA256. Only HPKE is measured for 1 KiB and 1 MiB bulk messages. |

Similar operations need separate interpretation by security assumptions and
wire format. Costs include API-level initialization, point expansion and copies
as invoked by each benchmark. Some hybrid operations use the public facade.
Key-generation trials retain initialized JCA generators where the interface
allows it. Setup builds inputs and generates verification/decryption fixtures
outside the timed method.

`ArtifactSizes` reports byte counts using DER public/private keys, raw KEM
encapsulations, ciphertext expansion for 32-byte messages and raw signature
lengths. HPKE ciphertext expansion includes the project envelope and tag, and
the composite row also reports the envelope signature length. Some ASN.1 sizes,
especially RSA private keys, depend on the key instance and encoding provider.
