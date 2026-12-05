package io.github.strangequark.hybridcrypto.spi;

/**
 * Encoding of suite-specific canonical key bytes. Implementations must be thread-safe, respect the
 * expected raw length and algorithm OID, and return new arrays. Private data is borrowed for a call.
 */
public interface KeyFormat {
    byte[] encodePublic(String oid, byte[] raw);
    byte[] encodePrivate(String oid, byte[] raw);
    byte[] decodePublic(String oid, int expectedSize, byte[] encoded);
    byte[] decodePrivate(String oid, int expectedSize, byte[] encoded);
}
