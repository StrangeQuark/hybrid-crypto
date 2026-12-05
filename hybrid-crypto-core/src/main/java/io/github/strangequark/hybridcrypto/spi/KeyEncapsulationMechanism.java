package io.github.strangequark.hybridcrypto.spi;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/** A complete KEM with fixed-size encapsulation and shared secret. */
public interface KeyEncapsulationMechanism extends KeySuite {
    int encapsulationSize();
    int sharedSecretSize();
    Encapsulated encapsulate(byte[] publicKey, SecureRandom random) throws GeneralSecurityException;
    byte[] decapsulate(byte[] privateKey, byte[] encapsulation) throws GeneralSecurityException;

    /** Newly allocated arrays, whose ownership transfers to the caller. */
    record Encapsulated(byte[] encapsulation, byte[] secret) {}
}
