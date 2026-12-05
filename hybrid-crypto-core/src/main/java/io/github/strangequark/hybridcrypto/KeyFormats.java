package io.github.strangequark.hybridcrypto;

import io.github.strangequark.hybridcrypto.spi.KeyFormat;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/** Canonical raw octets, DER SPKI/PKCS#8, and RFC 7468 PEM armor. */
public enum KeyFormats implements KeyFormat {
    RAW, DER, PEM;

    private static final int PEM_LINE_SIZE = 64;

    @Override public byte[] encodePublic(String oid, byte[] raw) { return encode(oid, raw, false); }
    @Override public byte[] encodePrivate(String oid, byte[] raw) { return encode(oid, raw, true); }

    @Override
    public byte[] decodePublic(String oid, int expectedSize, byte[] encoded) {
        return decode(oid, expectedSize, encoded, false);
    }

    @Override
    public byte[] decodePrivate(String oid, int expectedSize, byte[] encoded) {
        return decode(oid, expectedSize, encoded, true);
    }

    private byte[] encode(String oid, byte[] raw, boolean privateKey) {
        if (this == RAW) {
            return raw.clone();
        }
        byte[] der = der(oid, raw, privateKey);
        if (this == DER) {
            return der;
        }
        try {
            return armor(der, privateKey);
        } finally {
            Arrays.fill(der, (byte) 0);
        }
    }

    private byte[] decode(String oid, int size, byte[] encoded, boolean privateKey) {
        if (size < 1 || size > HybridCrypto.MAX_KEY_BYTES || encoded.length > HybridCrypto.MAX_KEY_BYTES) {
            throw new IllegalArgumentException("Invalid key length");
        }
        if (this == RAW) {
            if (encoded.length != size) {
                throw new IllegalArgumentException("Invalid key length");
            }
            return encoded.clone();
        }
        byte[] der = this == PEM ? unarmor(encoded, privateKey) : encoded;
        try {
            // In the supported canonical forms the fixed-length key is the last field.
            // A provider-generated prefix enforces exact DER, absent parameters and no extra fields.
            byte[] template = der(oid, new byte[size], privateKey);
            int prefix = template.length - size;
            if (der.length != template.length || !Arrays.equals(der, 0, prefix, template, 0, prefix)) {
                throw new IllegalArgumentException("Invalid key encoding or algorithm");
            }
            return Arrays.copyOfRange(der, prefix, der.length);
        } finally {
            if (this == PEM) {
                Arrays.fill(der, (byte) 0);
            }
        }
    }

    private static byte[] der(String oid, byte[] raw, boolean privateKey) {
        var algorithm = new AlgorithmIdentifier(new ASN1ObjectIdentifier(oid));
        try {
            return privateKey
                    ? new PrivateKeyInfo(algorithm, raw).getEncoded(ASN1Encoding.DER)
                    : new SubjectPublicKeyInfo(algorithm, raw).getEncoded(ASN1Encoding.DER);
        } catch (IOException failure) {
            throw new CryptoException("Key encoding failed");
        }
    }

    private static byte[] armor(byte[] der, boolean privateKey) {
        byte[] begin = boundary(true, privateKey);
        byte[] end = boundary(false, privateKey);
        byte[] base64 = Base64.getEncoder().encode(der);
        try {
            int lines = (base64.length + PEM_LINE_SIZE - 1) / PEM_LINE_SIZE;
            byte[] output = new byte[begin.length + end.length + base64.length + lines + 2];
            int offset = putBoundary(output, 0, begin);
            for (int start = 0; start < base64.length; start += PEM_LINE_SIZE) {
                int count = Math.min(PEM_LINE_SIZE, base64.length - start);
                System.arraycopy(base64, start, output, offset, count);
                offset += count;
                output[offset++] = '\n';
            }
            putBoundary(output, offset, end);
            return output;
        } finally {
            Arrays.fill(base64, (byte) 0);
        }
    }

    private static int putBoundary(byte[] output, int offset, byte[] label) {
        System.arraycopy(label, 0, output, offset, label.length);
        output[offset + label.length] = '\n';
        return offset + label.length + 1;
    }

    private static byte[] unarmor(byte[] pem, boolean privateKey) {
        byte[] begin = boundary(true, privateKey);
        byte[] end = boundary(false, privateKey);
        byte[] normalized = new byte[pem.length];
        byte[] base64 = new byte[pem.length];
        try {
            int length = 0;
            for (int i = 0; i < pem.length; i++) {
                if (pem[i] == '\r' && i + 1 < pem.length && pem[i + 1] == '\n') {
                    continue;
                }
                normalized[length++] = pem[i];
            }
            if (length > 0 && normalized[length - 1] == '\n') {
                length--;
            }
            int endOffset = length - end.length;
            if (endOffset <= begin.length + 2 || normalized[begin.length] != '\n'
                    || normalized[endOffset - 1] != '\n'
                    || !Arrays.equals(normalized, 0, begin.length, begin, 0, begin.length)
                    || !Arrays.equals(normalized, endOffset, length, end, 0, end.length)) {
                throw new IllegalArgumentException("Invalid PEM boundaries");
            }

            int count = 0;
            int line = 0;
            for (int i = begin.length + 1; i < endOffset; i++) {
                byte value = normalized[i];
                if (value == '\n') {
                    if (line == 0 || line > PEM_LINE_SIZE || (i < endOffset - 1 && line != PEM_LINE_SIZE)) {
                        throw new IllegalArgumentException("Invalid PEM line length");
                    }
                    line = 0;
                } else {
                    base64[count++] = value;
                    line++;
                }
            }
            return decodeBase64(base64, count);
        } finally {
            Arrays.fill(normalized, (byte) 0);
            Arrays.fill(base64, (byte) 0);
        }
    }

    private static byte[] decodeBase64(byte[] buffer, int count) {
        byte[] compact = Arrays.copyOf(buffer, count);
        try {
            byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(compact);
            } catch (IllegalArgumentException malformed) {
                throw new IllegalArgumentException("Invalid PEM base64");
            }
            byte[] canonical = Base64.getEncoder().encode(decoded);
            try {
                if (!Arrays.equals(compact, canonical)) {
                    Arrays.fill(decoded, (byte) 0);
                    throw new IllegalArgumentException("Noncanonical PEM base64");
                }
                return decoded;
            } finally {
                Arrays.fill(canonical, (byte) 0);
            }
        } finally {
            Arrays.fill(compact, (byte) 0);
        }
    }

    private static byte[] boundary(boolean begin, boolean privateKey) {
        String action = begin ? "BEGIN " : "END ";
        String type = privateKey ? "PRIVATE KEY" : "PUBLIC KEY";
        return ("-----" + action + type + "-----").getBytes(StandardCharsets.US_ASCII);
    }
}
