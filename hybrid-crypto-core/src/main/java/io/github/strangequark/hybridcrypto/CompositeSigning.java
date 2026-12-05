package io.github.strangequark.hybridcrypto;

import io.github.strangequark.hybridcrypto.spi.SignatureSuite;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPrivateKeySpec;
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec;
import org.bouncycastle.math.ec.rfc8032.Ed25519;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

final class CompositeSigning implements SignatureSuite {
    private static final ASN1ObjectIdentifier OID = new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.48");
    private static final String COMPOSITE = "MLDSA65-Ed25519-SHA512";
    private static final String ML_DSA = "ML-DSA-65";
    private static final String ED25519 = "Ed25519";
    private static final AlgorithmIdentifier ED25519_ALGORITHM =
            new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.3.101.112"));
    private static final int ML_DSA_PUBLIC_SIZE = 1952;
    private static final int COMPONENT_SEED_SIZE = 32;
    private final Provider provider;

    CompositeSigning(Provider provider) {
        this.provider = provider;
    }

    @Override public Suite suite() { return Suite.ML_DSA_65_ED25519; }
    @Override public String keyOid() { return OID.getId(); }
    @Override public int publicKeySize() { return 1984; }
    @Override public int privateKeySize() { return 64; }
    @Override public int signatureSize() { return 3373; }

    @Override
    public KeyMaterial generate(SecureRandom random) throws GeneralSecurityException {
        // The BC composite key generator looks up a globally installed "BC" provider.
        // Use its composite key containers with fresh, explicitly selected component generators.
        var mlDsa = KeyPairGenerator.getInstance(ML_DSA, provider);
        mlDsa.initialize(MLDSAParameterSpec.ml_dsa_65, random);
        var ed25519 = KeyPairGenerator.getInstance(ED25519, provider);
        ed25519.initialize(NamedParameterSpec.ED25519, random);
        KeyPair ml = mlDsa.generateKeyPair();
        KeyPair ed = ed25519.generateKeyPair();
        var pub = CompositePublicKey.builder(OID)
                .addPublicKey(ml.getPublic(), provider).addPublicKey(ed.getPublic(), provider).build();
        var priv = CompositePrivateKey.builder(OID)
                .addPrivateKey(ml.getPrivate(), provider).addPrivateKey(ed.getPrivate(), provider).build();

        byte[] der = priv.getEncoded();
        try {
            return new KeyMaterial(KeyFormats.DER.decodePublic(keyOid(), publicKeySize(), pub.getEncoded()),
                    KeyFormats.DER.decodePrivate(keyOid(), privateKeySize(), der));
        } finally {
            if (der != null) {
                Arrays.fill(der, (byte) 0);
            }
        }
    }

    @Override
    public void validatePublicKey(byte[] raw) throws GeneralSecurityException {
        if (raw.length != publicKeySize() || !Ed25519.validatePublicKeyFull(raw, ML_DSA_PUBLIC_SIZE)) {
            throw new InvalidKeyException("Invalid composite public key");
        }
        publicKey(raw);
    }

    @Override
    public void validatePrivateKey(byte[] raw) throws InvalidKeyException {
        if (raw.length != privateKeySize()) {
            throw new InvalidKeyException("Invalid composite private key");
        }
    }

    @Override
    public byte[] sign(byte[] raw, byte[] context, byte[] message, SecureRandom random)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(COMPOSITE, provider);
        signer.initSign(privateKey(raw), random);
        signer.setParameter(new ContextParameterSpec(context));
        signer.update(message);
        return signer.sign();
    }

    @Override
    public boolean verify(byte[] raw, byte[] context, byte[] message, byte[] signature)
            throws GeneralSecurityException {
        if (signature.length != signatureSize()) {
            return false;
        }
        Signature verifier = Signature.getInstance(COMPOSITE, provider);
        verifier.initVerify(publicKey(raw));
        verifier.setParameter(new ContextParameterSpec(context));
        verifier.update(message);
        try {
            return verifier.verify(signature);
        } catch (SignatureException malformed) {
            return false;
        }
    }

    private CompositePublicKey publicKey(byte[] raw) throws GeneralSecurityException {
        if (raw.length != publicKeySize()) {
            throw new InvalidKeyException("Invalid composite public key");
        }
        PublicKey ml = KeyFactory.getInstance(ML_DSA, provider).generatePublic(
                new MLDSAPublicKeySpec(MLDSAParameterSpec.ml_dsa_65, Arrays.copyOf(raw, ML_DSA_PUBLIC_SIZE)));
        byte[] edRaw = Arrays.copyOfRange(raw, ML_DSA_PUBLIC_SIZE, raw.length);
        try {
            var spki = new SubjectPublicKeyInfo(ED25519_ALGORITHM, edRaw);
            PublicKey ed = KeyFactory.getInstance(ED25519, provider)
                    .generatePublic(new X509EncodedKeySpec(spki.getEncoded(ASN1Encoding.DER)));
            return CompositePublicKey.builder(OID).addPublicKey(ml, provider).addPublicKey(ed, provider).build();
        } catch (IOException failure) {
            throw new InvalidKeyException("Invalid composite public key");
        }
    }

    private CompositePrivateKey privateKey(byte[] raw) throws GeneralSecurityException {
        validatePrivateKey(raw);
        byte[] mlSeed = Arrays.copyOf(raw, COMPONENT_SEED_SIZE);
        byte[] edSeed = Arrays.copyOfRange(raw, COMPONENT_SEED_SIZE, raw.length);
        try {
            var ml = KeyFactory.getInstance(ML_DSA, provider).generatePrivate(
                    new MLDSAPrivateKeySpec(MLDSAParameterSpec.ml_dsa_65, mlSeed));
            var ed = KeyFactory.getInstance(ED25519, provider).generatePrivate(
                    new EdECPrivateKeySpec(NamedParameterSpec.ED25519, edSeed));
            return CompositePrivateKey.builder(OID).addPrivateKey(ml, provider).addPrivateKey(ed, provider).build();
        } finally {
            Arrays.fill(mlSeed, (byte) 0);
            Arrays.fill(edSeed, (byte) 0);
        }
    }
}
