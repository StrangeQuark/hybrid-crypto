package io.github.strangequark.hybridcrypto;

/** Destroyable encryption private key. Export explicitly through {@link HybridCrypto}. */
public final class HybridPrivateKey extends SecretBytes {
    private final Suite suite;

    HybridPrivateKey(Suite suite, byte[] raw) {
        super(raw);
        this.suite = suite;
    }

    public Suite suite() { return suite; }
}
