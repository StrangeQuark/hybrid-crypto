package io.github.strangequark.hybridcrypto;

import io.github.strangequark.hybridcrypto.spi.EncryptionSuite;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.math.ec.rfc7748.X25519Field;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyPairGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;

import javax.security.auth.DestroyFailedException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.SecureRandom;
import java.util.Arrays;

final class XWingHpke implements EncryptionSuite {
    private static final int PUBLIC_SIZE = 1216;
    private static final int SEED_SIZE = 32;

    @Override public Suite suite() { return Suite.X_WING_HPKE; }
    @Override public String keyOid() { return "1.3.6.1.4.1.62253.25722"; }
    @Override public int publicKeySize() { return PUBLIC_SIZE; }
    @Override public int privateKeySize() { return SEED_SIZE; }
    @Override public int encapsulationSize() { return 1120; }
    @Override public int sharedSecretSize() { return 32; }
    @Override public int ciphertextOverhead() { return 16; }

    @Override
    public KeyMaterial generate(SecureRandom random) {
        var generator = new XWingKeyPairGenerator();
        generator.init(new XWingKeyGenerationParameters(random));
        var pair = generator.generateKeyPair();
        return new KeyMaterial(((XWingPublicKeyParameters) pair.getPublic()).getEncoded(),
                ((XWingPrivateKeyParameters) pair.getPrivate()).getSeed());
    }

    @Override
    public void validatePublicKey(byte[] raw) throws InvalidKeyException {
        publicKey(raw);
        // RFC 7748 lets implementations reject noncontributory inputs. A fixed public
        // validation scalar suffices for the provider's all-zero agreement check.
        if (!X25519.calculateAgreement(new byte[X25519.SCALAR_SIZE], 0, raw, PUBLIC_SIZE - X25519.POINT_SIZE,
                new byte[X25519.POINT_SIZE], 0)) {
            throw new InvalidKeyException("Invalid X-Wing public key");
        }
    }

    @Override
    public void validatePrivateKey(byte[] raw) {
        exact(raw, SEED_SIZE);
    }

    @Override
    public Encapsulated encapsulate(byte[] raw, SecureRandom random) throws GeneralSecurityException {
        SecretWithEncapsulation result = new XWingKEMGenerator(random).generateEncapsulated(publicKey(raw));
        try {
            return new Encapsulated(result.getEncapsulation(), result.getSecret());
        } finally {
            try {
                result.destroy();
            } catch (DestroyFailedException failure) {
                throw new GeneralSecurityException("Unable to destroy provider encapsulation");
            }
        }
    }

    @Override
    public byte[] decapsulate(byte[] raw, byte[] encapsulation) {
        exact(encapsulation, encapsulationSize());
        return new XWingKEMExtractor(privateKey(raw)).extractSecret(encapsulation);
    }

    @Override
    public Sealed seal(byte[] raw, byte[] info, byte[] aad, byte[] plaintext) throws GeneralSecurityException {
        HPKEContextWithEncapsulation sender = hpke().setupBaseS(publicKey(raw), info);
        try {
            return new Sealed(sender.getEncapsulation(), sender.seal(aad, plaintext));
        } catch (InvalidCipherTextException failure) {
            throw new GeneralSecurityException("HPKE seal failed");
        }
    }

    @Override
    public byte[] open(byte[] raw, byte[] info, byte[] aad, byte[] encapsulation, byte[] ciphertext)
            throws GeneralSecurityException {
        exact(encapsulation, encapsulationSize());
        XWingPrivateKeyParameters key = privateKey(raw);
        var pair = new AsymmetricCipherKeyPair(key.getPublicKeyParameters(), key);
        try {
            return hpke().setupBaseR(encapsulation, pair, info).open(aad, ciphertext);
        } catch (InvalidCipherTextException failure) {
            throw new GeneralSecurityException("HPKE authentication failed");
        }
    }

    private static HPKE hpke() {
        return new HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256);
    }

    private static XWingPublicKeyParameters publicKey(byte[] raw) throws InvalidKeyException {
        exact(raw, PUBLIC_SIZE);
        // X-Wing hashes the exact recipient key bytes. A seed-derived key always has
        // a canonical u-coordinate, even though X25519 itself accepts other encodings.
        int offset = PUBLIC_SIZE - X25519.POINT_SIZE;
        int[] u = X25519Field.create();
        X25519Field.decode255(raw, offset, u, 0);
        X25519Field.normalize(u);
        byte[] canonical = new byte[X25519.POINT_SIZE];
        X25519Field.encode(u, canonical);
        if (!Arrays.equals(raw, offset, raw.length, canonical, 0, canonical.length)) {
            throw new InvalidKeyException("Invalid X-Wing public key");
        }
        return new XWingPublicKeyParameters(raw);
    }

    private static XWingPrivateKeyParameters privateKey(byte[] raw) {
        exact(raw, SEED_SIZE);
        return new XWingPrivateKeyParameters(raw);
    }

    private static void exact(byte[] value, int size) {
        if (value.length != size) {
            throw new IllegalArgumentException("Incorrect X-Wing field length");
        }
    }
}
