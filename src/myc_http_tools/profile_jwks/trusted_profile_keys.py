"""Read the gateway profile JWKS into the keys a downstream trusts.

One ``kid`` names up to two keys, told apart by their algorithm: Ed25519 and
ML-DSA-65. Reading is tolerant of the document and strict with each entry:
an entry that is not exactly one of the two key forms (another key type, a
private member, a wrong length, a non-canonical ``kid``) is skipped, so a
gateway can publish key types this verifier does not know yet. A ``kid``
listed twice for the same algorithm is ambiguous and trusted for neither. A
document with no usable key is refused, so the verifier keeps its last valid
set. Same rules as the gateway and the other SDKs (``jwks-vectors.json``).
"""

import json
from collections import Counter
from types import MappingProxyType
from typing import Any, Mapping

from myc_http_tools.exceptions import ProfileSignatureConfigurationError
from myc_http_tools.profile_jwks.ed25519_public_jwk import (
    read_ed25519_public_jwk,
)
from myc_http_tools.profile_jwks.ml_dsa_public_jwk import (
    read_ml_dsa_65_public_jwk,
)
from myc_http_tools.trusted_profile_keys import TrustedProfileKeys

_JWKS = "profile JWKS"


def _invalid(problem: str) -> ProfileSignatureConfigurationError:
    return ProfileSignatureConfigurationError(f"{_JWKS} {problem}")


def _read_entries(document: bytes) -> list:
    try:
        parsed = json.loads(document.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise _invalid("is not JSON") from error

    entries = parsed.get("keys") if isinstance(parsed, dict) else None
    if not isinstance(entries, list) or len(entries) == 0:
        raise _invalid("has no keys array")

    return entries


def _unambiguous(keys: list[tuple[str, Any]]) -> Mapping[str, Any]:
    """Drop every ``kid`` listed more than once for one algorithm."""
    listed = Counter(kid for kid, _ in keys)

    return MappingProxyType(
        {kid: key for kid, key in keys if listed[kid] == 1}
    )


def trusted_profile_keys_from_jwks(document: bytes) -> TrustedProfileKeys:
    """Parse a JWKS document into the keys of both algorithms by ``kid``."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey,
    )

    classical: list[tuple[str, Any]] = []
    post_quantum: list[tuple[str, Any]] = []
    for entry in _read_entries(document):
        ed25519 = read_ed25519_public_jwk(entry)
        if ed25519 is not None:
            kid, raw = ed25519
            classical.append((kid, Ed25519PublicKey.from_public_bytes(raw)))
            continue

        ml_dsa_65 = read_ml_dsa_65_public_jwk(entry)
        if ml_dsa_65 is not None:
            post_quantum.append(ml_dsa_65)

    keys = TrustedProfileKeys(
        classical=_unambiguous(classical),
        post_quantum=_unambiguous(post_quantum),
    )
    if len(keys) == 0:
        raise _invalid("has no usable key")

    return keys
