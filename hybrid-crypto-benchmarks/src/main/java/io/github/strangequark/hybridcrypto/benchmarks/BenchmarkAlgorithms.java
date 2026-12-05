package io.github.strangequark.hybridcrypto.benchmarks;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

final class BenchmarkAlgorithms {
    static final Provider BC = new BouncyCastleProvider();
    private static final PSSParameterSpec PSS =
            new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
    private static final OAEPParameterSpec OAEP =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private BenchmarkAlgorithms() {}

    static KeyPairGenerator generator(String algorithm) throws GeneralSecurityException {
        if (algorithm.startsWith("RSA-")) {
            var generator = KeyPairGenerator.getInstance("RSA", BC);
            generator.initialize(Integer.parseInt(algorithm.substring(4)));
            return generator;
        }
        return KeyPairGenerator.getInstance(algorithm, BC);
    }

    static Signature signature(String algorithm) throws GeneralSecurityException {
        if (algorithm.startsWith("RSA-")) {
            var signature = Signature.getInstance("RSASSA-PSS", BC);
            signature.setParameter(PSS);
            return signature;
        }
        return Signature.getInstance(algorithm, BC);
    }

    static Cipher oaep(int mode, java.security.Key key) throws GeneralSecurityException {
        var cipher = Cipher.getInstance("RSA/NONE/OAEPWithSHA256AndMGF1Padding", BC);
        cipher.init(mode, key, OAEP);
        return cipher;
    }
}
