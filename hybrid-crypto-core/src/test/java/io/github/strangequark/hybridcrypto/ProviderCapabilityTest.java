package io.github.strangequark.hybridcrypto;

import io.github.strangequark.hybridcrypto.spi.CryptoProvider;
import io.github.strangequark.hybridcrypto.spi.EncryptionSuite;
import io.github.strangequark.hybridcrypto.spi.SignatureSuite;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProviderCapabilityTest {
    private final SignatureSuite signing = new CompositeSigning(new BouncyCastleProvider());
    private final EncryptionSuite encryption = new XWingHpke();

    @Test
    void detectsSignaturesThatIgnoreTheMessage() {
        var broken = ignoringArgument(SignatureSuite.class, signing, Set.of("sign", "verify"), 2);
        var crypto = HybridCrypto.builder().provider(new Provider(encryption, broken)).build();
        assertEquals("Signing provider capability check failed",
                assertThrows(CryptoException.class, crypto::validateCapabilities).getMessage());
    }

    @Test
    void detectsEncryptionThatIgnoresAssociatedData() {
        var broken = ignoringArgument(EncryptionSuite.class, encryption, Set.of("seal", "open"), 2);
        var crypto = HybridCrypto.builder().provider(new Provider(broken, signing))
                .experimentalAlgorithmsEnabled(true).build();
        assertEquals("Encryption provider accepted unauthenticated data",
                assertThrows(CryptoException.class, crypto::validateCapabilities).getMessage());
    }

    // Simulate a wiring error in an otherwise working adapter on both sides of a round trip.
    private static <T> T ignoringArgument(Class<T> type, T delegate, Set<String> methods, int index) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            if (methods.contains(method.getName())) {
                args[index] = new byte[0];
            }
            try {
                return method.invoke(delegate, args);
            } catch (InvocationTargetException wrapped) {
                throw wrapped.getCause();
            }
        }));
    }

    private record Provider(EncryptionSuite encryption, SignatureSuite signing) implements CryptoProvider {
        @Override public EncryptionSuite encryptionSuite(String name, boolean enabled) { return encryption; }
        @Override public SignatureSuite signatureSuite(String name) { return signing; }
    }
}
