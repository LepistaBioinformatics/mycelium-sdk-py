"""Downstream verifier whose trusted keys come from the gateway JWKS.

Enabled by ``MYCELIUM_JWKS_URL``; ``MYC_PROFILE_SIGNATURE_AUDIENCE`` is then
required, so a signed pair issued for another service is always refused. The
verification itself is the shared, local contract; only the keys are remote,
refreshed as described in ``ProfileKeyStore``.
``MYC_PROFILE_SIGNATURE_POLICY=dual`` additionally requires the gateway's
ML-DSA-65 signature on every profile.
"""

from typing import Optional

from myc_http_tools.exceptions import ProfileSignatureError
from myc_http_tools.functions.verify_profile_signature import (
    verify_and_decode_profile,
)
from myc_http_tools.models.profile import Profile
from myc_http_tools.profile_jwks.profile_key_store import ProfileKeyStore
from myc_http_tools.profile_jwks.read_signature_key_version import (
    read_signature_key_version,
)
from myc_http_tools.profile_signature_policy import ProfileSignaturePolicy
from myc_http_tools.profile_signature_verifier import ProfileSignatureVerifier


class JwksProfileSignatureVerifier:
    def __init__(
        self,
        store: ProfileKeyStore,
        tolerance_seconds: int,
        expected_audience: str,
        policy: ProfileSignaturePolicy = ProfileSignaturePolicy.CLASSICAL,
    ):
        self._store = store
        self.tolerance_seconds = tolerance_seconds
        self.expected_audience = expected_audience
        self.policy = policy

    @property
    def store(self) -> ProfileKeyStore:
        return self._store

    @property
    def requires_post_quantum_signature(self) -> bool:
        """Whether a request must also carry the post-quantum signature."""
        return self.policy.requires_post_quantum

    def prefetch(self) -> None:
        """Opt-in: download the key set now; failures are raised."""
        self._store.prefetch()

    def verify_and_decode(
        self,
        profile_header: str,
        signature_header: str,
        post_quantum_signature_header: Optional[str] = None,
        *,
        now_seconds: Optional[int] = None,
    ) -> Profile:
        """Verify the signed profile, refetching once on an unknown ``kid``.

        ``post_quantum_signature_header`` is the value of
        ``x-mycelium-profile-signature-pq`` (``None`` when absent); it is
        required under the ``dual`` policy and ignored under ``classical``.
        Blocking when the keys must be (re)fetched.
        """
        self._store.refresh_if_stale()
        _, generation = self._store.current()
        headers = (
            profile_header,
            signature_header,
            post_quantum_signature_header,
        )

        try:
            return self._verify_with_current_keys(*headers, now_seconds)
        except ProfileSignatureError as error:
            if not (
                self._deserves_refetch(
                    error, signature_header, post_quantum_signature_header
                )
                and self._store.refresh_after_unknown_key(generation)
            ):
                raise

        return self._verify_with_current_keys(*headers, now_seconds)

    def _deserves_refetch(
        self,
        error: ProfileSignatureError,
        signature_header: str,
        post_quantum_signature_header: Optional[str],
    ) -> bool:
        """Only an unknown but canonical ``kid`` justifies network work.

        The post-quantum header counts only under the policy that reads it.
        """
        if error.reason != "unknown_key":
            return False

        signatures = [signature_header]
        if (
            self.policy.requires_post_quantum
            and post_quantum_signature_header
        ):
            signatures.append(post_quantum_signature_header)

        return any(
            read_signature_key_version(signature) is not None
            for signature in signatures
        )

    def _verify_with_current_keys(
        self,
        profile_header: str,
        signature_header: str,
        post_quantum_signature_header: Optional[str],
        now_seconds: Optional[int],
    ) -> Profile:
        keys, _ = self._store.current()
        verifier = ProfileSignatureVerifier(
            keys=keys,
            tolerance_seconds=self.tolerance_seconds,
            expected_audience=self.expected_audience,
            policy=self.policy,
        )

        return verify_and_decode_profile(
            profile_header,
            signature_header,
            verifier,
            post_quantum_signature_header=post_quantum_signature_header,
            now_seconds=now_seconds,
        )
