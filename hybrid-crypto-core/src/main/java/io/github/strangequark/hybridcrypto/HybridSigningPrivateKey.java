package io.github.strangequark.hybridcrypto;

/** Destroyable signing private key. Export explicitly through {@link HybridCrypto}. */
public final class HybridSigningPrivateKey extends SecretBytes {
    private final Suite suite;

    HybridSigningPrivateKey(Suite suite, byte[] raw) {
        super(raw);
        this.suite = suite;
    }

    public Suite suite() { return suite; }
}
