package io.github.strangequark.hybridcrypto;

/** Immutable signing public key for one suite. */
public final class HybridSigningPublicKey {
    private final Suite suite;
    private final byte[] raw;

    HybridSigningPublicKey(Suite suite, byte[] raw) {
        this.suite = suite;
        this.raw = raw.clone();
    }

    public Suite suite() { return suite; }
    byte[] snapshot() { return raw.clone(); }
}
