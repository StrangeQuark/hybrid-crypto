package io.github.strangequark.hybridcrypto;

/** Immutable HPKE encapsulation and ciphertext, including the AEAD tag. */
public final class EncryptedPayload {
    private final Suite suite;
    private final byte[] encapsulation;
    private final byte[] ciphertext;

    EncryptedPayload(Suite suite, byte[] encapsulation, byte[] ciphertext) {
        this.suite = suite;
        this.encapsulation = encapsulation;
        this.ciphertext = ciphertext;
    }

    public Suite suite() { return suite; }
    public int formatVersion() { return Wire.VERSION; }
    public byte[] getEncapsulation() { return encapsulation.clone(); }
    public byte[] getCiphertext() { return ciphertext.clone(); }
    int ciphertextSize() { return ciphertext.length; }

    /** Encode the versioned envelope. Supply the original associated data separately to decrypt. */
    public byte[] encode() {
        return Wire.encode(Wire.Kind.CIPHERTEXT, suite, encapsulation, ciphertext);
    }
}
