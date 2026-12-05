package io.github.strangequark.hybridcrypto;

import io.github.strangequark.hybridcrypto.spi.CryptoProvider;
import io.github.strangequark.hybridcrypto.spi.EncryptionSuite;
import io.github.strangequark.hybridcrypto.spi.SignatureSuite;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;
import java.util.Objects;

/** Bouncy Castle lightweight X-Wing and HPKE with provider-pinned JCA composite signatures. */
public final class BouncyCastleCryptoProvider implements CryptoProvider {
    private final Provider signingProvider;

    /** Create a provider without modifying JVM provider registration. */
    public BouncyCastleCryptoProvider() {
        this(new BouncyCastleProvider());
    }

    /** Select a JCA provider for composite signing and its component services. */
    public BouncyCastleCryptoProvider(Provider signingProvider) {
        this.signingProvider = Objects.requireNonNull(signingProvider);
    }

    @Override
    public EncryptionSuite encryptionSuite(String name, boolean experimentalAlgorithmsEnabled) {
        if (!Suite.X_WING_HPKE.name().equals(name)) {
            throw new IllegalArgumentException("Unsupported encryption suite");
        }
        if (!experimentalAlgorithmsEnabled) {
            throw new IllegalArgumentException("Experimental suite requires explicit opt-in");
        }
        return new XWingHpke();
    }

    @Override
    public SignatureSuite signatureSuite(String name) {
        if (!Suite.ML_DSA_65_ED25519.name().equals(name)) {
            throw new IllegalArgumentException("Unsupported signing suite");
        }
        return new CompositeSigning(signingProvider);
    }
}
