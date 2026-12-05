package io.github.strangequark.hybridcrypto.spring;

import io.github.strangequark.hybridcrypto.BouncyCastleCryptoProvider;
import io.github.strangequark.hybridcrypto.HybridCrypto;
import io.github.strangequark.hybridcrypto.Suite;
import io.github.strangequark.hybridcrypto.spi.CryptoProvider;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import java.security.Provider;
import java.security.Security;

import static org.assertj.core.api.Assertions.assertThat;

class HybridCryptoAutoConfigurationTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(HybridCryptoAutoConfiguration.class));

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    static class AutoDiscovery {}

    @Test
    void bootDiscoversTheStarterFromItsImportsResource() {
        new ApplicationContextRunner().withUserConfiguration(AutoDiscovery.class)
                .run(context -> assertThat(context).hasSingleBean(HybridCrypto.class));
    }

    @Test
    void configuresSigningWithoutGlobalProviderMutation() {
        Provider[] before = Security.getProviders();
        runner.run(context -> {
            assertThat(context).hasSingleBean(HybridCrypto.class);
            HybridCrypto crypto = context.getBean(HybridCrypto.class);
            assertThat(crypto.signingSuite()).isEqualTo(Suite.ML_DSA_65_ED25519);
            assertThat(crypto.encryptionSuite()).isEmpty();
            assertThat(Security.getProviders()).containsExactly(before);
        });
    }

    @Test
    void explicitlyEnablesXWingAndHonorsSigningOnlyPolicy() {
        runner.withPropertyValues("hybrid-crypto.experimental-algorithms-enabled=true",
                        "hybrid-crypto.encryption.suite=X-WING-HPKE")
                .run(context -> assertThat(context.getBean(HybridCrypto.class).encryptionSuite())
                        .contains(Suite.X_WING_HPKE));
        runner.withPropertyValues("hybrid-crypto.experimental-algorithms-enabled=true",
                        "hybrid-crypto.encryption.suite=NONE")
                .run(context -> assertThat(context.getBean(HybridCrypto.class).encryptionSuite()).isEmpty());
    }

    @Test
    void refusesExperimentalUnknownAndInvalidConfigurationAtStartup() {
        runner.withPropertyValues("hybrid-crypto.encryption.suite=X-WING-HPKE")
                .run(context -> assertThat(context.getStartupFailure()).hasRootCauseMessage(
                        "Experimental suite requires explicit opt-in"));
        runner.withPropertyValues("hybrid-crypto.signing.suite=Ed25519")
                .run(context -> assertThat(context.getStartupFailure()).hasRootCauseMessage("Unsupported signing suite"));
        runner.withPropertyValues("hybrid-crypto.misspelled-property=true")
                .run(context -> assertThat(context.getStartupFailure()).isNotNull());
    }

    @Test
    void disabledAndCustomBeansBackOff() {
        runner.withPropertyValues("hybrid-crypto.enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean(HybridCrypto.class));
        HybridCrypto custom = HybridCrypto.builder().build();
        runner.withBean(HybridCrypto.class, () -> custom)
                .withPropertyValues("hybrid-crypto.encryption.suite=X-WING-HPKE")
                .run(context -> {
                    assertThat(context).hasSingleBean(HybridCrypto.class);
                    assertThat(context.getBean(HybridCrypto.class)).isSameAs(custom);
                });
    }

    @Test
    void verifiesProviderCapabilitiesAtStartup() {
        runner.withBean(CryptoProvider.class, () -> new BouncyCastleCryptoProvider(Security.getProvider("SUN")))
                .run(context -> assertThat(context.getStartupFailure()).hasRootCauseMessage("Key generation failed"));
        runner.withBean(CryptoProvider.class, BouncyCastleCryptoProvider::new)
                .run(context -> assertThat(context).hasSingleBean(HybridCrypto.class));
    }

    @Test
    void registersOnlyWhenRequestedAndDoesNotReplaceProviders() {
        Provider original = Security.getProvider("BC");
        var config = runner.withPropertyValues("hybrid-crypto.register-bouncy-castle-provider=true");
        try {
            config.run(context -> {
                assertThat(context).hasSingleBean(HybridCrypto.class);
                assertThat(Security.getProvider("BC")).isInstanceOf(BouncyCastleProvider.class);
                if (original != null) {
                    assertThat(Security.getProvider("BC")).isSameAs(original);
                }
            });
            config.withBean(CryptoProvider.class, BouncyCastleCryptoProvider::new)
                    .run(context -> assertThat(context.getStartupFailure()).hasRootCauseMessage(
                            "Global registration is available only for the default provider"));
        } finally {
            if (original == null) {
                Security.removeProvider("BC");
            }
        }
    }
}
