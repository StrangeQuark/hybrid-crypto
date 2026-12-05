package io.github.strangequark.hybridcrypto;

/** Owns the public encapsulation and the destroyable shared secret. */
public final class EncapsulationResult implements AutoCloseable {
    private final Encapsulation encapsulation;
    private final SharedSecret sharedSecret;

    EncapsulationResult(Encapsulation encapsulation, SharedSecret sharedSecret) {
        this.encapsulation = encapsulation;
        this.sharedSecret = sharedSecret;
    }

    public Encapsulation getEncapsulation() { return encapsulation; }
    public SharedSecret getSharedSecret() { return sharedSecret; }

    @Override public void close() { sharedSecret.close(); }
}
