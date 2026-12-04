"""One Ed25519 public key as a JSON Web Key (RFC 8037, ``kty: OKP``).

Reading is strict: a private member (``d``), another key type or curve, an
``x`` that is not 32 bytes of unpadded Base64URL, a non-canonical ``kid``, a
non-signature ``use`` or another ``alg`` is not an Ed25519 public key.
Unknown members are ignored (RFC 7517).
"""

from typing import Any, Optional

from myc_http_tools.functions.decode_unpadded_base64url import (
    decode_unpadded_base64url,
)
from myc_http_tools.profile_jwks.jwk_members import member_is, read_kid
from myc_http_tools.profile_signature_scheme import CLASSICAL_SCHEME

_ED25519_PUBLIC_KEY_BYTES = 32


def read_ed25519_public_jwk(entry: Any) -> Optional[tuple[str, bytes]]:
    """``(kid, raw public key)`` of one JWK, or ``None`` when it is not one."""
    if not isinstance(entry, dict) or "d" in entry:
        return None

    is_ed25519 = (
        member_is(entry, "kty", "OKP", True)
        and member_is(entry, "crv", "Ed25519", True)
        and member_is(entry, "use", "sig", False)
        and member_is(entry, "alg", CLASSICAL_SCHEME.algorithm, False)
    )
    kid = read_kid(entry)
    raw = decode_unpadded_base64url(entry.get("x"))
    if not is_ed25519 or kid is None or raw is None:
        return None

    return (kid, raw) if len(raw) == _ED25519_PUBLIC_KEY_BYTES else None
