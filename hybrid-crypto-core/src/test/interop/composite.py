"""Wrapper around the IETF LAMPS reference implementation cited by RFC 10073."""

import sys

reference_directory, command = sys.argv[1:]
sys.path.insert(0, reference_directory)
from generate_test_vectors import getNewInstanceByName

scheme = getNewInstanceByName("id-MLDSA65-Ed25519-SHA512")
context = bytes.fromhex("4843525902010002")
message = b"independent RFC 10073 reference peer"

if command == "sign":
    scheme.keyGen()
    raw = scheme.sign(message, context)
    print("# Produced by the RFC 10073 reference implementation at f0627ab")
    print("pk=" + scheme.public_key_bytes().hex())
    print("message=" + message.hex())
    print("wire=" + (context + raw).hex())
elif command == "verify":
    public_key, wire = (bytes.fromhex(sys.stdin.readline().strip()) for _ in range(2))
    if len(wire) != 3381 or wire[:8] != context:
        raise ValueError("Invalid composite signature envelope")
    scheme.loadPK(public_key)
    scheme.verify(wire[8:], message, context)
    print("verified")
else:
    raise ValueError("use sign or verify")
