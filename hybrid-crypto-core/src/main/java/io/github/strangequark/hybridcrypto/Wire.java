package io.github.strangequark.hybridcrypto;

import java.util.Arrays;

final class Wire {
    static final int VERSION = 1;
    static final int HEADER_SIZE = 8;

    enum Kind {
        CIPHERTEXT(1), SIGNATURE(2), ENCAPSULATION(3);

        private final int code;

        Kind(int code) {
            this.code = code;
        }
    }

    private Wire() {}

    static byte[] header(Kind kind, Suite suite) {
        return new byte[] {'H', 'C', 'R', 'Y', (byte) kind.code, VERSION,
                (byte) (suite.id() >>> 8), (byte) suite.id()};
    }

    static void validate(byte[] encoded, Kind kind, Suite suite, int minimum, int maximum) {
        if (encoded.length < HEADER_SIZE + minimum || encoded.length > HEADER_SIZE + maximum
                || !Arrays.equals(encoded, 0, HEADER_SIZE, header(kind, suite), 0, HEADER_SIZE)) {
            throw new IllegalArgumentException("Invalid wire format, version or suite");
        }
    }

    static byte[] encode(Kind kind, Suite suite, byte[] body) {
        return encode(kind, suite, body, new byte[0]);
    }

    static byte[] encode(Kind kind, Suite suite, byte[] first, byte[] second) {
        byte[] encoded = Arrays.copyOf(header(kind, suite), HEADER_SIZE + first.length + second.length);
        System.arraycopy(first, 0, encoded, HEADER_SIZE, first.length);
        System.arraycopy(second, 0, encoded, HEADER_SIZE + first.length, second.length);
        return encoded;
    }
}
