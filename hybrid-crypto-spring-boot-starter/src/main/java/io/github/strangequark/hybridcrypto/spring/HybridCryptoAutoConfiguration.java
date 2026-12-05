package io.github.strangequark.hybridcrypto.spring;

import io.github.strangequark.hybridcrypto.BouncyCastleCryptoProvider;
import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.spi.CryptoProvider;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.security.Provider;
import java.security.Security;

/** Creates an application-local crypto service and checks configured capabilities at startup. */
@AutoConfiguration
@ConditionalOnClass(HybridCrypto.class)
@ConditionalOnProperty(prefix = "hybrid-crypto", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnMissingBean(HybridCrypto.class)
@EnableConfigurationProperties(HybridCryptoProperties.class)
public class HybridCryptoAutoConfiguration {
    @Bean
    HybridCrypto hybridCrypto(HybridCryptoProperties properties, ObjectProvider<CryptoProvider> providers) {
        CryptoProvider configured = providers.getIfAvailable();
        if (configured != null && properties.registerBouncyCastleProvider()) {
            throw new IllegalArgumentException("Global registration is available only for the default provider");
        }

        BouncyCastleProvider localBc = null;
        if (configured == null) {
            localBc = new BouncyCastleProvider();
            configured = new BouncyCastleCryptoProvider(localBc);
        }

        var builder = HybridCrypto.builder()
                .provider(configured)
                .experimentalAlgorithmsEnabled(properties.experimentalAlgorithmsEnabled())
                .signingSuite(properties.signing().suite());
        String encryption = properties.encryption().suite();
        if ("NONE".equals(encryption)) {
            builder.withoutEncryption();
        } else if (encryption != null) {
            builder.encryptionSuite(encryption);
        }

        HybridCrypto crypto = builder.build();
        crypto.validateCapabilities();
        if (properties.registerBouncyCastleProvider()) {
            register(localBc);
        }
        return crypto;
    }

    private static void register(BouncyCastleProvider provider) {
        if (Security.addProvider(provider) != -1) {
            return;
        }
        Provider installed = Security.getProvider(provider.getName());
        if (installed == null || installed.getClass() != provider.getClass()
                || !installed.getVersionStr().equals(provider.getVersionStr())) {
            throw new IllegalStateException("A different JVM security provider already uses the BC name");
        }
    }
}
