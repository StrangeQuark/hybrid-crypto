package io.github.strangequark.hybridcrypto;

/** Immutable public ciphertext from a KEM exchange. */
public final class Encapsulation {
    private final Suite suite;
    private final byte[] raw;

    Encapsulation(Suite suite, byte[] raw) {
        this.suite = suite;
        this.raw = raw;
    }

    public Suite suite() { return suite; }
    public int formatVersion() { return Wire.VERSION; }
    public byte[] getEncapsulation() { return raw.clone(); }

    /** Encode the versioned KEM envelope. */
    public byte[] encode() {
        return Wire.encode(Wire.Kind.ENCAPSULATION, suite, raw);
    }
}
