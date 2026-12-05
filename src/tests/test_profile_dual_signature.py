"""Dual (Ed25519 + ML-DSA-65) profile signature: contract and policy.

``mock/profile-signature/dual-vectors.json`` is produced by the gateway's
real signers and publisher (Rust). This suite must reach the same decision
and ``reason`` for every vector, under the policy the vector names.
"""

import hashlib
import json
from pathlib import Path

import pytest

# Verification needs the `signature` extra.
pytest.importorskip("cryptography")
pytest.importorskip("jwt")

from myc_http_tools import settings  # noqa: E402
from myc_http_tools.exceptions import ProfileSignatureError  # noqa: E402
from myc_http_tools.functions import (  # noqa: E402
    verify_and_decode_profile,
)
from myc_http_tools.functions.verify_ml_dsa_65_signature import (  # noqa: E402
    ml_dsa_65_is_available,
)
from myc_http_tools.profile_jwks import (  # noqa: E402
    FetchedProfileJwks,
    JwksProfileSignatureVerifier,
    ProfileJwksUrl,
    ProfileKeyStore,
    trusted_profile_keys_from_jwks,
)
from myc_http_tools.profile_signature_policy import (  # noqa: E402
    ProfileSignaturePolicy,
)
from myc_http_tools.profile_signature_scheme import (  # noqa: E402
    CLASSICAL_SCHEME,
    POST_QUANTUM_SCHEME,
)
from myc_http_tools.profile_signature_verifier import (  # noqa: E402
    ProfileSignatureVerifier,
)

FIXTURE = (
    Path(__file__).parent / "mock" / "profile-signature" / "dual-vectors.json"
)
GATEWAY_FIXTURE = (
    Path(__file__).resolve().parents[3]
    / "mycelium-api-gateway"
    / "lib"
    / "http_tools"
    / "test"
    / "mock"
    / "profile-signature"
    / "dual-vectors.json"
)

CONTRACT = json.loads(FIXTURE.read_text(encoding="utf-8"))
KEY_SETS = CONTRACT["keySets"]
VECTORS = {vector["name"]: vector for vector in CONTRACT["vectors"]}


def test_this_runtime_verifies_ml_dsa_65():
    """Without it every ``dual`` vector below would be meaningless."""
    assert ml_dsa_65_is_available()


# ? ---------------------------------------------------------------------------
# ? Contract vectors (Rust -> Python)
# ? ---------------------------------------------------------------------------


def verifier_for(vector) -> ProfileSignatureVerifier:
    return ProfileSignatureVerifier(
        keys=trusted_profile_keys_from_jwks(
            KEY_SETS[vector["keySet"]].encode("utf-8")
        ),
        tolerance_seconds=vector["toleranceSeconds"],
        expected_audience=vector["expectedAudience"],
        policy=ProfileSignaturePolicy(vector["policy"]),
    )


def outcome(vector) -> str:
    try:
        verify_and_decode_profile(
            vector["profileHeader"],
            vector["signature"],
            verifier_for(vector),
            post_quantum_signature_header=vector["postQuantumSignature"],
            now_seconds=vector["nowSeconds"],
        )
    except ProfileSignatureError as rejected:
        return rejected.reason

    return "valid"


@pytest.mark.parametrize("vector", VECTORS.values(), ids=list(VECTORS))
def test_dual_contract_vector(vector):
    assert outcome(vector) == vector["expected"]


def test_contract_covers_both_policies_and_the_new_reason():
    assert {vector["policy"] for vector in VECTORS.values()} == {
        "classical",
        "dual",
    }
    assert "missing_post_quantum_signature" in {
        vector["expected"] for vector in VECTORS.values()
    }


def test_contract_constants_match_the_sdk():
    contract = CONTRACT["contract"]

    assert contract["signatureHeader"] == settings.DEFAULT_PROFILE_SIGNATURE_KEY
    assert (
        contract["postQuantumSignatureHeader"]
        == settings.DEFAULT_PROFILE_SIGNATURE_PQ_KEY
    )
    assert contract["profileHeader"] == settings.DEFAULT_PROFILE_KEY
    assert contract["policyVariable"] == settings.PROFILE_SIGNATURE_POLICY_ENV
    assert contract["policies"] == [
        policy.value for policy in ProfileSignaturePolicy
    ]
    assert (
        ProfileSignaturePolicy.from_variable(None).value
        == contract["defaultPolicy"]
    )
    assert contract["algorithm"] == CLASSICAL_SCHEME.algorithm
    assert contract["maxSignatureBytes"] == CLASSICAL_SCHEME.max_bytes
    assert contract["postQuantumAlgorithm"] == POST_QUANTUM_SCHEME.algorithm
    assert (
        contract["maxPostQuantumSignatureBytes"]
        == POST_QUANTUM_SCHEME.max_bytes
    )


@pytest.mark.skipif(
    not GATEWAY_FIXTURE.exists(), reason="gateway checkout not available"
)
def test_fixture_copy_matches_gateway_output():
    def digest(path: Path) -> str:
        normalized = path.read_bytes().replace(b"\r\n", b"\n")
        return hashlib.sha256(normalized).hexdigest()

    assert digest(FIXTURE) == digest(GATEWAY_FIXTURE)


# ? ---------------------------------------------------------------------------
# ? Strictness of the post-quantum token encoding
# ? ---------------------------------------------------------------------------


def with_post_quantum_signature(signature: str) -> dict:
    return {**VECTORS["valid_dual"], "postQuantumSignature": signature}


def test_padded_post_quantum_segments_are_malformed():
    valid = VECTORS["valid_dual"]["postQuantumSignature"]
    header, payload, signature = valid.split(".")

    for forged in (
        f"{header}.{payload}=.{signature}",
        f"{header}.{payload}.{signature}=",
        f"{header}.{payload}.{signature[:-1]}+",
    ):
        assert outcome(with_post_quantum_signature(forged)) == (
            "malformed_signature"
        )


def test_truncated_post_quantum_signature_is_invalid():
    valid = VECTORS["valid_dual"]["postQuantumSignature"]
    header, payload, signature = valid.split(".")

    for forged in (
        f"{header}.{payload}.",
        f"{header}.{payload}.{signature[:-4]}",
    ):
        assert outcome(with_post_quantum_signature(forged)) == (
            "invalid_signature"
        )


# ? ---------------------------------------------------------------------------
# ? JWKS refetch on an unknown post-quantum kid
# ? ---------------------------------------------------------------------------


URL = ProfileJwksUrl.parse("https://gateway.test/jwks.json", False)


class FakeGateway:
    def __init__(self, key_set: str):
        self.published = key_set
        self.fetches = 0

    def __call__(self, _url):
        self.fetches += 1

        return FetchedProfileJwks(
            keys=trusted_profile_keys_from_jwks(
                KEY_SETS[self.published].encode("utf-8")
            ),
            max_age_seconds=600,
        )


def jwks_verifier(gateway, policy: ProfileSignaturePolicy):
    vector = VECTORS["valid_dual"]

    return JwksProfileSignatureVerifier(
        ProfileKeyStore(URL, gateway, 0),
        vector["toleranceSeconds"],
        vector["expectedAudience"],
        policy,
    )


def verify(target, vector):
    return target.verify_and_decode(
        vector["profileHeader"],
        vector["signature"],
        vector["postQuantumSignature"],
        now_seconds=vector["nowSeconds"],
    )


def test_unknown_post_quantum_kid_refetches_under_the_dual_policy():
    gateway = FakeGateway("postQuantumKey2Only")
    target = jwks_verifier(gateway, ProfileSignaturePolicy.DUAL)
    target.prefetch()

    gateway.published = "dual"

    assert verify(target, VECTORS["valid_dual"]).is_staff
    assert gateway.fetches == 2


def test_unknown_post_quantum_kid_is_refused_when_the_refetch_has_no_key():
    gateway = FakeGateway("classicalOnly")
    target = jwks_verifier(gateway, ProfileSignaturePolicy.DUAL)
    target.prefetch()

    with pytest.raises(ProfileSignatureError) as rejected:
        verify(target, VECTORS["valid_dual"])

    assert rejected.value.reason == "unknown_key"
    assert gateway.fetches == 2


def test_classical_policy_never_fetches_for_the_post_quantum_header():
    gateway = FakeGateway("postQuantumKey2Only")
    target = jwks_verifier(gateway, ProfileSignaturePolicy.CLASSICAL)
    target.prefetch()

    assert verify(target, VECTORS["valid_dual"]).is_staff
    assert gateway.fetches == 1
