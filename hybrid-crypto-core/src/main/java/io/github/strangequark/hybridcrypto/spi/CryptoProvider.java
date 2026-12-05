package io.github.strangequark.hybridcrypto.spi;

/** Supplies complete suites by name. Providers must reject unsupported names without substitution. */
public interface CryptoProvider {
    /** Resolve the requested suite under the caller's explicit experimental policy. */
    EncryptionSuite encryptionSuite(String name, boolean experimentalAlgorithmsEnabled);
    SignatureSuite signatureSuite(String name);
}
