package io.github.strangequark.hybridcrypto;

/** A cryptographic operation failed. Messages deliberately omit provider and input details. */
public final class CryptoException extends RuntimeException {
    @java.io.Serial
    private static final long serialVersionUID = 1L;

    public CryptoException(String message) {
        super(message);
    }
}
