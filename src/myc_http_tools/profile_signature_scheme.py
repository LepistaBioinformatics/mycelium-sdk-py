"""One of the two signatures a profile can carry, and its fixed rules.

Each header accepts exactly one algorithm: an Ed25519 token in the
post-quantum header (or the reverse) is an unsupported algorithm, so a
signature can never stand in for the other.
"""

from dataclasses import dataclass

from myc_http_tools.settings import (
    MAX_PROFILE_SIGNATURE_BYTES,
    MAX_PROFILE_SIGNATURE_PQ_BYTES,
)


@dataclass(frozen=True)
class ProfileSignatureScheme:
    """The only ``alg`` a header accepts, its size limit in bytes and the
    reason reported when the header is absent or empty."""

    algorithm: str
    max_bytes: int
    missing_reason: str


CLASSICAL_SCHEME = ProfileSignatureScheme(
    algorithm="EdDSA",
    max_bytes=MAX_PROFILE_SIGNATURE_BYTES,
    missing_reason="missing_signature",
)

POST_QUANTUM_SCHEME = ProfileSignatureScheme(
    algorithm="ML-DSA-65",
    max_bytes=MAX_PROFILE_SIGNATURE_PQ_BYTES,
    missing_reason="missing_post_quantum_signature",
)
