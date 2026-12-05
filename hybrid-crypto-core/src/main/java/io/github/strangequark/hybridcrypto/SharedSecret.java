package io.github.strangequark.hybridcrypto;

/** Destroyable KEM output. Use the secret in a protocol with key derivation and confirmation. */
public final class SharedSecret extends SecretBytes {
    SharedSecret(byte[] bytes) {
        super(bytes);
    }

    /** Return an independent copy. The caller is responsible for clearing it. */
    public byte[] copyBytes() {
        return snapshot();
    }
}
