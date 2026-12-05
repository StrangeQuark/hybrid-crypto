package io.github.strangequark.hybridcrypto;

/** Immutable encryption public key for one suite. */
public final class HybridPublicKey {
    private final Suite suite;
    private final byte[] raw;

    HybridPublicKey(Suite suite, byte[] raw) {
        this.suite = suite;
        this.raw = raw.clone();
    }

    public Suite suite() { return suite; }
    byte[] snapshot() { return raw.clone(); }
}
