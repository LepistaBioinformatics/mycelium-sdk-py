"""Strict Base64URL without padding (RFC 7515 section 2).

The standard library decoder skips characters outside the alphabet and
accepts non-canonical trailing bits; key material and signatures are only
accepted in their one canonical encoding.
"""

import base64
import re
from typing import Any, Optional

_ALPHABET = re.compile(r"^[A-Za-z0-9_-]*$")


def decode_unpadded_base64url(value: Any) -> Optional[bytes]:
    """The decoded bytes, or ``None`` when ``value`` is not canonical."""
    if not (isinstance(value, str) and _ALPHABET.fullmatch(value)):
        return None

    if len(value) % 4 == 1:
        return None

    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return raw if canonical == value else None
