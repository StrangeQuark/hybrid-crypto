package io.github.strangequark.hybridcrypto.spi;

import java.security.GeneralSecurityException;

/** A reviewed one-shot public-key encryption construction and its corresponding KEM. */
public interface EncryptionSuite extends KeyEncapsulationMechanism {
    int ciphertextOverhead();
    Sealed seal(byte[] publicKey, byte[] info, byte[] aad, byte[] plaintext)
            throws GeneralSecurityException;
    byte[] open(byte[] privateKey, byte[] info, byte[] aad, byte[] encapsulation, byte[] ciphertext)
            throws GeneralSecurityException;

    /** Newly allocated arrays, whose ownership transfers to the caller. */
    record Sealed(byte[] encapsulation, byte[] ciphertext) {}
}
