package io.github.strangequark.hybridcrypto;

/** Immutable signature produced in the context of a versioned signature envelope. */
public final class HybridSignature {
    private final Suite suite;
    private final byte[] raw;

    HybridSignature(Suite suite, byte[] raw) {
        this.suite = suite;
        this.raw = raw;
    }

    public Suite suite() { return suite; }
    public int formatVersion() { return Wire.VERSION; }
    public byte[] getSignature() { return raw.clone(); }

    /** Encode the versioned signature envelope. */
    public byte[] encode() {
        return Wire.encode(Wire.Kind.SIGNATURE, suite, raw);
    }
}
