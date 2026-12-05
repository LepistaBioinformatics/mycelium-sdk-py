# mycelium-sdk-py

Mycelium SDK for Python backends — decode the `x-mycelium-profile` header injected by the
Mycelium API Gateway and enforce tenant/account/role authorization with a fluent, typed API.
Published on PyPI as `mycelium-http-tools` (import as `myc_http_tools`).

Part of the Mycelium SDK family, alongside
[`mycelium-sdk-go`](https://github.com/LepistaBioinformatics/mycelium-sdk-go) (Go) and
[`mycelium-sdk-js`](https://github.com/LepistaBioinformatics/mycelium-sdk-js) (Node/TypeScript).
All three have full parity against the gateway's Rust `core::Profile` — the same method
surface (`permit_flags`/`deny_flags`, tenant-wide and admin helpers) and the same wire
contract (`perm` serialized as `"read"`/`"write"`).

## Requirements

- Python **>= 3.12**
- The `fastapi` extra pulls in `zstandard` (required to decode/encode compressed profiles)
  and `fastapi`; the `signature` extra also pulls in `zstandard`
- The `signature` extra requires `cryptography` **>= 48.0.0** (already a dependency of
  `PyJWT[crypto]`; no new package): it is the first release whose wheels verify ML-DSA-65,
  needed by the `dual` signature policy

## Install

```bash
# Core only (framework-agnostic)
pip install mycelium-http-tools

# With the FastAPI adapter (+ zstandard)
pip install mycelium-http-tools[fastapi]

# With profile signature verification (PyJWT[crypto] + cryptography>=48 + zstandard)
pip install mycelium-http-tools[fastapi,signature]

# Development (all extras + tooling)
pip install mycelium-http-tools[dev,fastapi,signature]
```

### Known dependency issue: `opentelemetry-api` 1.46.0

`opentelemetry-api` 1.46.0 (released 2026-12-04) changed `get_logger()`. With
FastAPI 0.165.1 or older, FastAPI's built-in telemetry then raises a
`TypeError` on **every** request and the application answers a bare `500`,
whatever the route does. This is unrelated to this SDK, but a service that
installs it with the `fastapi` extra is a FastAPI service, so:

- the `fastapi` extra excludes that one release (`opentelemetry-api != 1.46.0`),
  so a fresh install resolves to a working pair;
- if your lock file already pins `opentelemetry-api == 1.46.0`, move it to
  1.46.1 or newer, or upgrade FastAPI to 0.165.2 or newer. Either one fixes it.

## Core usage

```python
from myc_http_tools.functions import decode_and_decompress_profile_from_base64

profile = decode_and_decompress_profile_from_base64(header_value)

related_accounts = (
    profile
    .with_read_access()
    .on_tenant(tenant_id)
    .with_roles(["admin"])
    .on_account(account_id)
    .get_related_account_or_error()
)
```

Every filter method returns a copy — the original `Profile` is never mutated.

### Federated grants

Grants the user holds on peer gateway instances arrive in `profile.federated_resources`
(wire member `federatedResources`; each one is a licensed resource plus the `issuer` peer
instance id). Every filter above works on the local `licensed_resources` only, so a chain
never mistakes a foreign grant for a local one unless it opts in. Both opt-ins must come
first in a chain: called after another filter they fail closed (no licensed resources):

```python
# Local grants plus every federated grant
profile.with_federated().with_roles(["admin"]).get_related_account_or_error()

# Only the grants one peer instance asserted (local grants dropped)
profile.from_issuer(issuer_id).with_roles(["admin"]).get_ids_or_error()
```

`decode_and_decompress_profile_from_base64` raises `ProfileDecodingError` on any failure
(empty input, invalid Base64, failed decompression, or invalid JSON). It is strict by
default; pass `strict=False` to fall back to treating the payload as uncompressed (useful
in development). To produce a header value (e.g. in tests), use the encode counterpart:

```python
from myc_http_tools.functions import compress_and_encode_profile_to_base64

encoded = compress_and_encode_profile_to_base64(profile)  # requires the zstandard extra
```

## FastAPI usage

Install with the `fastapi` extra, then choose one of three integration styles.

### Dependency injection (recommended)

```python
from fastapi import FastAPI, Depends
from myc_http_tools.models.profile import Profile
from myc_http_tools.fastapi import (
    get_profile_from_header,
    get_profile_from_header_required,
)

app = FastAPI()

# Optional profile (None if the header is missing in development)
@app.get("/whoami")
async def whoami(profile: Profile | None = Depends(get_profile_from_header)):
    return {"accId": str(profile.acc_id) if profile else None}

# Required profile (raises if the header is missing/undecodable)
@app.get("/admin")
async def admin(profile: Profile = Depends(get_profile_from_header_required)):
    profile.has_admin_privileges_or_error()
    return {"accId": str(profile.acc_id)}
```

### Middleware

```python
from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware
from myc_http_tools.fastapi import profile_middleware

app = FastAPI()
app.add_middleware(BaseHTTPMiddleware, dispatch=profile_middleware)

@app.get("/whoami")
async def whoami(request: Request):
    profile = request.state.profile  # from the x-mycelium-profile header
    return {"accId": str(profile.acc_id) if profile else None}
```

### Manual extraction

```python
from fastapi import FastAPI, Request
from myc_http_tools.fastapi import get_profile_from_request

app = FastAPI()

@app.get("/whoami")
async def whoami(request: Request):
    profile = get_profile_from_request(request)
    return {"accId": str(profile.acc_id) if profile else None}
```

The DI and middleware helpers are environment-gated: in development a missing/invalid
header resolves to `None`; in production a missing header responds `403` and an undecodable
header `401`. The environment is read from the `ENVIRONMENT` variable (default
`development`).

## Profile signature verification (opt-in)

When the gateway is configured with `[core.profileSigning]`, it adds
`x-mycelium-profile-signature` to every request that carries
`x-mycelium-profile`: a compact JWS (`alg: EdDSA`, `kid: <key version>`) over
`{iat, ph, aud}`, where `ph` is the SHA-256 of the exact profile header and
`aud` the downstream service name. The gateway publishes its public keys as a
JWKS at `/.well-known/mycelium-profile-jwks.json`; this SDK downloads them,
caches them and verifies every signature locally.

> **Rollout order is mandatory.** Confirm the gateway in front of this service
> is already signing **before** setting `MYCELIUM_JWKS_URL` here. A service
> that verifies behind a gateway that does not sign rejects every request
> (403). To roll back, unset `MYCELIUM_JWKS_URL` here first, then disable
> signing in the gateway.

Enable it by installing the `signature` extra and pointing the SDK at the
gateway. `MYCELIUM_JWKS_URL` accepts either the complete JWKS endpoint or just
the gateway address (`mycelium.example.com`, `https://mycelium.example.com/prod`),
to which `/.well-known/mycelium-profile-jwks.json` is appended; `https://` is
assumed when no scheme is given:

```bash
export MYCELIUM_JWKS_URL="https://gateway.internal/.well-known/mycelium-profile-jwks.json"
# Required with MYCELIUM_JWKS_URL: this service's name as registered in the gateway
export MYC_PROFILE_SIGNATURE_AUDIENCE=billing-api
# Optional: accepted clock skew, both directions (default 60 seconds, 1..300)
export MYC_PROFILE_SIGNATURE_TOLERANCE_SECONDS=60
# Optional: which signatures are required, classical (default) or dual
# export MYC_PROFILE_SIGNATURE_POLICY=dual
# Local development only: accept an http:// JWKS URL (logs a warning)
# export MYCELIUM_JWKS_ALLOW_INSECURE_HTTP=true
```

Configure at startup so a misconfigured service never starts.
`configure_profile_signature()` validates the settings; the JWKS is downloaded
on the **first signed request**, and requests fail closed (403) until it is
available. Requests only reach this service through the gateway, so the
gateway is up when that first request arrives: the service never depends on
the gateway to start (both can start in any order). Pass
`prefetch=True` to download the keys at startup instead (blocking, at most
5 seconds; raises `ProfileJwksFetchError` when the gateway is unreachable).
Without `configure_profile_signature()` the settings are loaded on first use
and invalid settings make requests fail with 500:

```python
from contextlib import asynccontextmanager
from fastapi import FastAPI
from myc_http_tools import configure_profile_signature

@asynccontextmanager
async def lifespan(app):
    # raises ProfileSignatureConfigurationError (invalid settings);
    # the keys are downloaded on the first signed request
    configure_profile_signature()
    yield

app = FastAPI(lifespan=lifespan)
```

With `MYCELIUM_JWKS_URL` set, the four FastAPI entry points
(`get_profile_from_request`, `profile_middleware`,
`get_profile_from_header`, `get_profile_from_header_required`) verify before
decoding and answer **403** `Unable to verify Mycelium profile` on any
signature rejection, **in every `ENVIRONMENT`**: the development leniency never applies to
a failed signature. Duplicate profile/signature headers are rejected.
Under the `dual` policy they also require `x-mycelium-profile-signature-pq`
(see below). Without
that variable nothing changes, except that a signed profile logs one warning
per process (`MYCELIUM_JWKS_URL` is not set, so nothing is verified). The
required header dependency preserves FastAPI 422 when the profile header is
absent. Internal/configuration errors return generic 500 and never run the
handler.

Key handling follows the gateway contract (`jwks-vectors.json`):

- the set is cached for the `max-age` sent by the gateway (bounded to
  1 minute..1 day, 12 hours when absent), then refreshed;
- a signature with an unknown `kid` triggers one refetch, at most every
  30 seconds, so gateway key rotation needs no change or restart here;
- until a first set is downloaded, a failed attempt is retried after
  5 seconds, so a service started before the gateway recovers quickly;
- if a refresh fails, the last valid set is kept and the failure is logged
  (standard `logging`); one day (86400 seconds) after the set expired it
  stops being trusted and requests fail closed until a refresh succeeds;
- while keys are cached, a request never waits for a refresh another request
  already started: it verifies with the cached set;
- the fetch is bounded (5 seconds in total, 64 KiB, redirects never followed);
- one `kid` names up to two keys, told apart by algorithm: Ed25519
  (`kty: OKP`) and ML-DSA-65 (`kty: AKP`, `alg: ML-DSA-65`, RFC 9964). Each
  entry is read strictly, and an entry that is not exactly one of the two
  forms (private material, another key type or parameter set, a wrong key
  length, a non-canonical `kid`, a `use` other than `sig`) is **skipped**; a
  `kid` listed twice for the same algorithm is trusted for neither. The
  document is refused only when it is not a key set or no usable key is
  left. (Before 0.5.0 a single such entry refused the whole document, so
  older SDKs refuse the key set of a gateway that signs twice.)

Any present but invalid setting (non-`https` URL without the development
switch, URL with credentials, missing audience, invalid tolerance, a policy
other than `classical`/`dual`, a value other than `true`/`false` for the
switch, missing `signature` extra, `dual` on a runtime that cannot verify
ML-DSA-65) is a configuration error, never "verification disabled". Tolerance must be an
integer between 1 and 300 (seconds), matching the other SDKs. The JWKS URL
comes only from configuration, never from a request.

Custom integrations can call the verifier directly; the raw decoder
`decode_and_decompress_profile_from_base64` does **not** verify anything:

```python
from myc_http_tools import load_profile_signature_verifier_from_env

verifier = load_profile_signature_verifier_from_env()  # once, at startup
if verifier is None:
    raise RuntimeError("Profile verification must be configured for this service")
# optional: download the keys now (raises ProfileJwksFetchError);
# otherwise they are downloaded on the first verify_and_decode call
verifier.prefetch()
profile = verifier.verify_and_decode(
    profile_header,
    signature_header,
    # value of x-mycelium-profile-signature-pq, or None when absent:
    # required under the dual policy, ignored under classical
    post_quantum_signature_header,
)
```

`verify_and_decode` may block while keys are (re)fetched; call it from a
worker thread in async code.

### Post-quantum signatures (`dual` policy)

A gateway configured with `postQuantumSignatures = "dual"` signs every profile
twice: the Ed25519 signature above, plus `x-mycelium-profile-signature-pq`, a
second compact JWS over the same `{iat, ph, aud}` claims with
`alg: ML-DSA-65` (FIPS 204, pure ML-DSA with an empty context) and the key
version as `kid`. Its ML-DSA-65 public keys are published in the same JWKS.

`MYC_PROFILE_SIGNATURE_POLICY` decides what this service requires:

| Policy | Behavior |
|---|---|
| `classical` (default) | Only `x-mycelium-profile-signature` is verified, exactly as before. `x-mycelium-profile-signature-pq` is **never read**: an absent, invalid or repeated value cannot refuse a request. |
| `dual` | The Ed25519 signature is verified first (its rejection reason wins), then the ML-DSA-65 one by the same rules, against the ML-DSA-65 key of its own `kid` (the two `kid`s need not be equal) and a limit of 8192 bytes. An absent or empty header is rejected (`missing_post_quantum_signature`), a repeated one too (`duplicate_header`). Each header accepts one algorithm only, so neither signature can stand in for the other. An unknown `kid` in either header triggers the JWKS refetch described above. |

The value is trimmed; anything other than `classical` or `dual` is a
configuration error. `dual` needs ML-DSA-65 verification from `cryptography`
(48.0.0 or later, on a backend with ML-DSA such as the OpenSSL 3.5+ of the
official wheels): when it is unavailable, `configure_profile_signature()`
raises `ProfileSignatureConfigurationError` at startup; it never falls back
to `classical`.

> **Upgrade order is mandatory.**
> 1. Upgrade every service to this SDK version, keeping the default
>    `classical` policy. From 0.5.0 the SDK accepts the JWKS of a gateway
>    that signs twice; older versions refuse it and reject every request.
> 2. Switch the gateway to `postQuantumSignatures = "dual"`.
> 3. Set `MYC_PROFILE_SIGNATURE_POLICY=dual` in each service.
>
> To roll back, undo the steps in reverse order.

Limits (by design): a captured valid pair can be replayed to the same service
during the tolerance window; only `x-mycelium-profile` is signed, so derive
identity from the profile, not from `x-mycelium-email`/`x-mycelium-role`
alone. Mount the middleware only where a profile is required: public or
health routes do not receive a profile from the gateway.

## Error handling

All SDK errors extend `MyceliumError` (`message`, `code`, `exp_true`):

| Error | Code | Raised by |
|---|---|---|
| `ProfileSignatureError` | `MYC_PROFILE_SIGNATURE_INVALID` | `verify_profile_signature` / `verify_and_decode_profile` (carries a log-safe `reason`, e.g. `invalid_signature` or `missing_post_quantum_signature`) |
| `ProfileSignatureConfigurationError` | `MYC_PROFILE_SIGNATURE_CONFIG_INVALID` | Invalid `MYCELIUM_JWKS_*` / `MYC_PROFILE_SIGNATURE_*` setting, `dual` policy without ML-DSA-65 support, or a JWKS with no usable key |
| `ProfileJwksFetchError` | `MYC_PROFILE_JWKS_FETCH_FAILED` | The gateway JWKS could not be downloaded (`prefetch=True` at startup: abort) |
| `ProfileDecodingError` | `MYC00020` | `decode_and_decompress_profile_from_base64` on any decode failure |
| `InsufficientLicensesError` | `MYC00019` | `get_related_account_or_error()` when licensed resources are present but empty |
| `InsufficientPrivilegesError` | `MYC00019` | Any method requiring a privilege the profile lacks (carries `filtering_state`) |

## License

Apache-2.0
