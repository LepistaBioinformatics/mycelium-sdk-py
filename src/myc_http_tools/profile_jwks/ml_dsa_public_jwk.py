"""One ML-DSA-65 public key as a JSON Web Key (RFC 9964, ``kty: AKP``).

The post-quantum counterpart of the Ed25519 JWK, published by the gateway
next to the Ed25519 key of the same ``kid``. Reading is strict: a private
member (``priv``, ``d``), another key type, a missing or different ``alg``,
a ``pub`` that is not the raw 1952-byte key in unpadded Base64URL, a
non-canonical ``kid`` or a non-signature ``use`` is not an ML-DSA-65 public
key. Unknown members are ignored (RFC 7517).
"""

from typing import Any, Optional

from myc_http_tools.functions.decode_unpadded_base64url import (
    decode_unpadded_base64url,
)
from myc_http_tools.functions.verify_ml_dsa_65_signature import (
    ML_DSA_65_PUBLIC_KEY_BYTES,
)
from myc_http_tools.profile_jwks.jwk_members import member_is, read_kid
from myc_http_tools.profile_signature_scheme import POST_QUANTUM_SCHEME

_PRIVATE_MEMBERS = ("priv", "d")


def read_ml_dsa_65_public_jwk(entry: Any) -> Optional[tuple[str, bytes]]:
    """``(kid, raw public key)`` of one JWK, or ``None`` when it is not one."""
    if not isinstance(entry, dict):
        return None

    if any(member in entry for member in _PRIVATE_MEMBERS):
        return None

    is_ml_dsa_65 = (
        member_is(entry, "kty", "AKP", True)
        and member_is(entry, "alg", POST_QUANTUM_SCHEME.algorithm, True)
        and member_is(entry, "use", "sig", False)
    )
    kid = read_kid(entry)
    raw = decode_unpadded_base64url(entry.get("pub"))
    if not is_ml_dsa_65 or kid is None or raw is None:
        return None

    return (kid, raw) if len(raw) == ML_DSA_65_PUBLIC_KEY_BYTES else None
