"""The gateway public keys a downstream trusts, by key version.

One ``kid`` names up to two keys, told apart by their algorithm: Ed25519
(``EdDSA``) and ML-DSA-65. Kept free of parsing and network concerns; see
``profile_jwks.trusted_profile_keys`` for how a JWKS document is read.
"""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, Optional

from myc_http_tools.profile_signature_scheme import (
    CLASSICAL_SCHEME,
    POST_QUANTUM_SCHEME,
)

_NO_KEYS: Mapping[str, Any] = MappingProxyType({})


@dataclass(frozen=True)
class TrustedProfileKeys:
    """Read-only keys by canonical ``kid``.

    ``classical`` holds ``Ed25519PublicKey`` objects. ``post_quantum`` holds
    raw 1952-byte ML-DSA-65 public keys, so a key set that lists them can be
    read on a runtime that cannot verify ML-DSA (``classical`` policy).
    """

    classical: Mapping[str, Any] = _NO_KEYS
    post_quantum: Mapping[str, bytes] = _NO_KEYS

    def key_for(self, kid: str, algorithm: str) -> Optional[Any]:
        """The key of ``kid`` for one JOSE algorithm, when it is trusted."""
        if algorithm == CLASSICAL_SCHEME.algorithm:
            return self.classical.get(kid)

        if algorithm == POST_QUANTUM_SCHEME.algorithm:
            return self.post_quantum.get(kid)

        return None

    def __len__(self) -> int:
        return len(self.classical) + len(self.post_quantum)
