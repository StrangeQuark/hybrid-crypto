package io.github.strangequark.hybridcrypto;

/** An encryption key pair whose private material is destroyed when the pair closes. */
public final class HybridKeyPair implements AutoCloseable {
    private final HybridPublicKey publicKey;
    private final HybridPrivateKey privateKey;

    HybridKeyPair(HybridPublicKey publicKey, HybridPrivateKey privateKey) {
        this.publicKey = publicKey;
        this.privateKey = privateKey;
    }

    public HybridPublicKey getPublic() { return publicKey; }
    public HybridPrivateKey getPrivate() { return privateKey; }

    @Override public void close() { privateKey.close(); }
}
