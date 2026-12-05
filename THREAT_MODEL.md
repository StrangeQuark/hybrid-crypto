# Threat model

The relying application runs the library locally, authenticates key selection,
holds private keys and validates application protocol state. The attacker can
record, modify, replay, truncate and inject any externally transported envelope
or claimed key. Future attackers may have a cryptographically relevant quantum
computer. An attacker with the ability to compromise the operating system, JVM,
application, provider, or configured randomness is outside the protection boundary.

| Threat | Coverage and assumptions |
| --- | --- |
| Passive collection with later quantum attack | X-Wing combines X25519 and ML-KEM-768 using the draft's analyzed combiner. Security depends on the stated gap-CDH or ML-KEM assumptions and the SHA-3/SHAKE model, as well as on secure provider code, entropy, authenticated key distribution and key custody. A later compromise of the static recipient private key exposes recorded traffic encrypted to it. |
| Ciphertext injection or changes | HPKE derives fresh AEAD keys and nonces for each message. The versioned header is bound through HPKE `info` and external AAD through AES-GCM. Anyone holding the recipient public key can create a valid envelope. Validate sender identity using an authenticated application protocol and use application state to detect replay. |
| Forged signatures | RFC 10073 binds both components, its suite domain and the envelope context. Verification requires success from both components. Use authenticated verification keys and follow the RFC's key-reuse restrictions. |
| Downgrade, algorithm confusion or false key selection | The facade requires local suite selection, typed keys, strict key OIDs and supported envelope IDs. Use trusted peer key identifiers and route legacy protocols under explicit policy. |
| Chosen or substituted KEM ciphertext | Implicit rejection can return an unrelated shared secret for a wrong key or certain altered ciphertexts. The higher-level protocol must authenticate the key exchange transcript and confirm possession of the derived key. Use HPKE for ordinary application messages and dedicate separate recipient keys to raw KEM protocols. |
| Malformed inputs and resource pressure | Parsers enforce bounds and canonical encodings before invoking the provider. Applications must also cap transport sizes, concurrent operations and request rates before allocating large arrays. |
| Memory disclosure or side channels | The facade clears accessible private-key and shared-secret arrays, uses provider operations for cryptography and keeps failures generic. Providers can retain expanded keys, intermediate values or other copies until collection. JVM/JIT behavior, heap dumps, profiling, swap, snapshots and co-resident attacks require host-level controls. |
| Endpoint and application mistakes | Authentication, authorization, key rotation, persistent storage, secret distribution, ordered framing and authenticated handling of application metadata belong to the consuming system. |

HPKE acceptance authenticates the ciphertext and AAD under the derived key.
A relying system must determine independently whose message it is, whether the
message is fresh and whether the requested operation is allowed. Ciphertext
length remains observable. Pad or frame sensitive metadata at the application
layer according to its protocol.

Private-key export produces plaintext. Protect it before writing to persistent
storage and restrict access to backups, process dumps and diagnostic facilities.
Best-effort array clearing is a lifetime reduction measure under managed runtime
semantics. No constant-time guarantee across JVMs and hardware has been verified.

Bouncy Castle 1.87 implements the primitives and composite operations. Provider
configuration, patch status, runtime trust and availability form part of this
library's assumptions. Custom provider and key-format implementations run in the
consumer's process with access to sensitive data.

[RFC 9180 security considerations](https://www.rfc-editor.org/rfc/rfc9180.html#section-9),
[X-Wing draft security considerations](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#section-6),
[RFC 10073 security considerations](https://www.rfc-editor.org/rfc/rfc10073.html#section-9).
