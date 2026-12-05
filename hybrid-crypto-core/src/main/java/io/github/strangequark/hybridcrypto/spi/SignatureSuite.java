package io.github.strangequark.hybridcrypto.spi;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/** A reviewed signature construction with cryptographically bound application context. */
public interface SignatureSuite extends KeySuite {
    int signatureSize();
    byte[] sign(byte[] privateKey, byte[] context, byte[] message, SecureRandom random)
            throws GeneralSecurityException;
    boolean verify(byte[] publicKey, byte[] context, byte[] message, byte[] signature)
            throws GeneralSecurityException;
}
