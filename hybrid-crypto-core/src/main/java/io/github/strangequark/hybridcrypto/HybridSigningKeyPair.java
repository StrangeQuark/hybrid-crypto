package io.github.strangequark.hybridcrypto;

/** A signing key pair whose private material is destroyed when the pair closes. */
public final class HybridSigningKeyPair implements AutoCloseable {
    private final HybridSigningPublicKey publicKey;
    private final HybridSigningPrivateKey privateKey;

    HybridSigningKeyPair(HybridSigningPublicKey publicKey, HybridSigningPrivateKey privateKey) {
        this.publicKey = publicKey;
        this.privateKey = privateKey;
    }

    public HybridSigningPublicKey getPublic() { return publicKey; }
    public HybridSigningPrivateKey getPrivate() { return privateKey; }

    @Override public void close() { privateKey.close(); }
}
