package io.github.strangequark.hybridcrypto.spi;

import io.github.strangequark.hybridcrypto.Suite;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/**
 * Canonical key representation for a complete suite. Implementations must be thread-safe.
 * Arrays passed to SPI methods are borrowed for the call. Implementations must never retain or modify them.
 */
public interface KeySuite {
    Suite suite();
    String keyOid();
    int publicKeySize();
    int privateKeySize();
    KeyMaterial generate(SecureRandom random) throws GeneralSecurityException;
    void validatePublicKey(byte[] raw) throws GeneralSecurityException;
    void validatePrivateKey(byte[] raw) throws GeneralSecurityException;

    /** Newly allocated canonical key arrays, whose ownership transfers to the caller. */
    record KeyMaterial(byte[] publicKey, byte[] privateKey) {}
}
