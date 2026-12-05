package io.github.strangequark.hybridcrypto;

import java.util.Objects;

/** A complete suite's stable wire identifier, name, specification and maturity. */
public record Suite(int id, String name, String specification, boolean experimental) {
    /** X-Wing HPKE and the associated X-Wing key and encapsulation format. */
    public static final Suite X_WING_HPKE = new Suite(1, "X-WING-HPKE",
            "RFC 9180 + draft-connolly-cfrg-xwing-kem-11", true);
    /** RFC 10073 composite ML-DSA-65 and Ed25519 with SHA-512. */
    public static final Suite ML_DSA_65_ED25519 = new Suite(2, "ML-DSA-65-ED25519", "RFC 10073", false);

    public Suite {
        if (id < 1 || id > 65535 || Objects.requireNonNull(name).isBlank()
                || Objects.requireNonNull(specification).isBlank()) {
            throw new IllegalArgumentException("Invalid suite descriptor");
        }
    }
}
