"""Pure ML-DSA-65 verification (FIPS 204, empty context string).

Provided by ``cryptography`` (48 or later, on a backend that implements
ML-DSA). Nothing is imported at module load, so the package keeps working
without the ``signature`` extra and on older runtimes under the
``classical`` policy.
"""

ML_DSA_65_PUBLIC_KEY_BYTES = 1952


def ml_dsa_65_is_available() -> bool:
    """Whether this runtime can verify ML-DSA-65 signatures."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PublicKey,
        )
    except ImportError:
        return False

    try:
        MLDSA65PublicKey.from_public_bytes(bytes(ML_DSA_65_PUBLIC_KEY_BYTES))
    except UnsupportedAlgorithm:
        return False

    return True


def verify_ml_dsa_65_signature(
    public_key: bytes, message: bytes, signature: bytes
) -> bool:
    """Whether ``signature`` is ``public_key``'s signature of ``message``."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PublicKey,
    )

    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(
            signature, message
        )
    except InvalidSignature:
        return False

    return True
