package io.github.strangequark.hybridcrypto;

import java.io.IOException;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Properties;

record Vectors(Properties values) {
    static Vectors load(String name) throws IOException {
        var values = new Properties();
        try (var input = Vectors.class.getResourceAsStream("/vectors/" + name + ".properties")) {
            values.load(Objects.requireNonNull(input, name));
        }
        return new Vectors(values);
    }

    byte[] bytes(String field) {
        return HexFormat.of().parseHex(Objects.requireNonNull(values.getProperty(field), field));
    }
}
