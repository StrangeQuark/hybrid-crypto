package io.github.strangequark.hybridcrypto;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.prng.FixedSecureRandom;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class KnownAnswerTest {
    @ParameterizedTest
    @ValueSource(ints = {1, 2, 3})
    void xwingAppendixC(int number) throws Exception {
        Vectors vector = Vectors.load("xwing-" + number);
        var suite = new XWingHpke();
        var keys = suite.generate(new FixedSecureRandom(vector.bytes("sk")));
        assertArrayEquals(vector.bytes("sk"), keys.privateKey());
        assertArrayEquals(vector.bytes("pk"), keys.publicKey());
        var result = suite.encapsulate(keys.publicKey(), new FixedSecureRandom(vector.bytes("eseed")));
        assertArrayEquals(vector.bytes("ct"), result.encapsulation());
        assertArrayEquals(vector.bytes("ss"), result.secret());
        assertArrayEquals(vector.bytes("ss"), suite.decapsulate(keys.privateKey(), vector.bytes("ct")));

        HybridCrypto crypto = HybridCrypto.builder().experimentalAlgorithmsEnabled(true).build();
        try (var key = crypto.importPrivateKey(vector.bytes("sk"), KeyFormats.RAW);
             var secret = crypto.decapsulate(crypto.decodeEncapsulation(
                     Wire.encode(Wire.Kind.ENCAPSULATION, Suite.X_WING_HPKE, vector.bytes("ct"))), key)) {
            assertArrayEquals(vector.bytes("ss"), secret.copyBytes());
        }
    }

    @Test
    void rfc10073AppendixE() throws Exception {
        Vectors vector = Vectors.load("rfc10073");
        var implementation = new CompositeSigning(new BouncyCastleProvider());
        byte[] message = "The quick brown fox jumps over the lazy dog.".getBytes(US_ASCII);
        byte[] context = "The lethargic, colorless dog sat beneath the energetic, stationary fox.".getBytes(US_ASCII);
        assertTrue(implementation.verify(vector.bytes("pk"), new byte[0], message, vector.bytes("s")));
        assertTrue(implementation.verify(vector.bytes("pk"), context, message, vector.bytes("sWithContext")));
        assertFalse(implementation.verify(vector.bytes("pk"), context, message, vector.bytes("s")));

        var crypto = HybridCrypto.builder().build();
        var pub = crypto.importSigningPublicKey(vector.bytes("pk"), KeyFormats.RAW);
        try (var key = crypto.importSigningPrivateKey(vector.bytes("sk_pkcs8"), KeyFormats.DER)) {
            assertArrayEquals(vector.bytes("sk"), crypto.exportSigningPrivateKey(key, KeyFormats.RAW));
            assertTrue(crypto.verify(message, crypto.sign(message, key), pub));
            assertTrue(implementation.verify(vector.bytes("pk"), context, message,
                    implementation.sign(vector.bytes("sk"), context, message, new SecureRandom())));
        }
    }

    @Test
    void nistAcvpMlKem768KeyGeneration() throws Exception {
        Vectors vector = Vectors.load("acvp-ml-kem-768");
        byte[] seed = Arrays.copyOf(vector.bytes("d"), 64);
        System.arraycopy(vector.bytes("z"), 0, seed, 32, 32);
        var key = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed);
        assertArrayEquals(vector.bytes("ek"), key.getPublicKey());
        assertArrayEquals(vector.bytes("dk"), key.getEncoded());
    }

    @Test
    void nistAcvpMlDsa65KeyGeneration() throws Exception {
        Vectors vector = Vectors.load("acvp-ml-dsa-65");
        var key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, vector.bytes("seed"));
        assertArrayEquals(vector.bytes("pk"), key.getPublicKey());
        assertArrayEquals(vector.bytes("sk"), key.getEncoded());
    }

    @Test
    void rfc7748Section62AndRfc8032Section71() {
        var hex = HexFormat.of();
        byte[] result = new byte[32];
        assertTrue(X25519.calculateAgreement(
                hex.parseHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"), 0,
                hex.parseHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"), 0,
                result, 0));
        assertEquals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", hex.formatHex(result));
        assertTrue(Ed25519.verify(hex.parseHex(
                        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                                + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"), 0,
                hex.parseHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), 0,
                new byte[0], 0, 0));
    }
}
