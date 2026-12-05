"""Which signatures a downstream requires on a profile.

``CLASSICAL`` requires the Ed25519 signature and never reads a post-quantum
one. ``DUAL`` requires both, each valid on its own: the profile stays
authentic as long as either scheme holds. The default is ``CLASSICAL`` so a
service can be upgraded before its gateway signs twice; a value that is
neither is a configuration error, never the default.
"""

from enum import Enum
from typing import Optional

from myc_http_tools.exceptions import ProfileSignatureConfigurationError
from myc_http_tools.settings import PROFILE_SIGNATURE_POLICY_ENV


class ProfileSignaturePolicy(Enum):
    CLASSICAL = "classical"
    DUAL = "dual"

    @classmethod
    def from_variable(cls, raw: Optional[str]) -> "ProfileSignaturePolicy":
        """Parse ``MYC_PROFILE_SIGNATURE_POLICY``, or use the default."""
        if raw is None:
            return cls.CLASSICAL

        try:
            return cls(raw.strip())
        except ValueError as error:
            raise ProfileSignatureConfigurationError(
                f"{PROFILE_SIGNATURE_POLICY_ENV} must be classical or dual"
            ) from error

    @property
    def requires_post_quantum(self) -> bool:
        return self is ProfileSignaturePolicy.DUAL
