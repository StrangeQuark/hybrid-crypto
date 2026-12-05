package io.github.strangequark.hybridcrypto.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Auto-configuration settings for local cryptographic services. */
@ConfigurationProperties(prefix = "hybrid-crypto", ignoreUnknownFields = false)
public record HybridCryptoProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue("false") boolean experimentalAlgorithmsEnabled,
        @DefaultValue("false") boolean registerBouncyCastleProvider,
        @DefaultValue Encryption encryption,
        @DefaultValue Signing signing) {

    /**
     * @param suite Accepted encryption suite. Omit for signing-only by default, or set NONE to
     *              keep encryption disabled when experimental algorithms are enabled.
     */
    public record Encryption(String suite) {
        public Encryption {
            rejectBlank(suite);
        }
    }

    /** @param suite Accepted composite signing suite. */
    public record Signing(@DefaultValue("ML-DSA-65-ED25519") String suite) {
        public Signing {
            rejectBlank(suite);
        }
    }

    private static void rejectBlank(String suite) {
        if (suite != null && suite.isBlank()) {
            throw new IllegalArgumentException("Cryptographic suite name cannot be blank");
        }
    }
}
