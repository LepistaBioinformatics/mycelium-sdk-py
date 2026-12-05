"""Strict reading of the JWK members both profile key forms share."""

from typing import Any, Mapping, Optional

from myc_http_tools.profile_signature_verifier import is_canonical_key_version


def member_is(
    entry: Mapping[str, Any], name: str, expected: str, required: bool
) -> bool:
    """Whether ``name`` is ``expected`` (or absent, when not required)."""
    if name not in entry:
        return not required

    return entry[name] == expected


def read_kid(entry: Mapping[str, Any]) -> Optional[str]:
    """The ``kid``, when it is a canonical positive integer."""
    kid = entry.get("kid")
    if isinstance(kid, str) and is_canonical_key_version(kid):
        return kid

    return None
