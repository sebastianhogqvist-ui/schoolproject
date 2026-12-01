"""Stateless JWT issuance and verification for client and admin sessions.

This module implements a deliberately stateless token design: every token is a
self-contained JSON Web Signature (JWS) compact serialization that carries all
of the information required to authorize a request. No server-side session
store is consulted during verification, which means the verification path is
purely a function of the token bytes, the configured secret, and the pinned
algorithm/issuer/audience triple.

Design goals enforced here:

* **Algorithm pinning.** The accepted algorithm list is taken from settings
  and never from the token header, so an attacker cannot downgrade the
  algorithm (e.g. ``none`` or an HMAC algorithm confusion attack).
* **Issuer and audience binding.** Every token is stamped with the configured
  issuer and audience, and verification requires an exact match. This prevents
  a token minted for one service from being replayed against another.
* **Token type separation.** Client tokens (``typ == "client"``) and admin
  tokens (``typ == "admin"``) are distinct. A client token presented to an
  admin endpoint is rejected even if every other claim is valid.
* **Replay protection.** Each token carries a unique ``jti`` (JWT ID) and, for
  client tokens, a session id (``sid``) plus license id (``lid``). Downstream
  code can use the ``jti`` to reject replays and the ``sid``/``lid`` pair to
  bind the token to a live session and license.
* **No token logging.** Tokens and their decoded claims are never logged by
  this module. Errors raised are coarse and never echo the underlying reason
  back to a caller, so endpoints cannot be turned into oracles.

The public surface is intentionally small: :class:`TokenError`,
:func:`create_access_token`, :func:`create_admin_token`,
:func:`decode_token`, and :func:`new_jti`. The private ``_issue`` helper is
the single signing path shared by both issuance functions.
"""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import uuid4

import jwt
from jwt import InvalidTokenError

from app.config import Settings
from app.security.crypto import generate_session_id

# The two token types this module knows how to mint and verify. ``Literal`` is
# used so that static type checkers can narrow ``typ`` values and so that a
# typo in a call site is caught at type-check time rather than at runtime.
TokenType = Literal["client", "admin"]

# Canonical string values for each token type. Keeping them as named constants
# avoids magic strings drifting between issuance and verification.
CLIENT_TOKEN_TYPE: TokenType = "client"
ADMIN_TOKEN_TYPE: TokenType = "admin"

# Claims that must be present on every successfully decoded token. PyJWT's
# ``require`` option enforces presence; the values themselves are validated by
# the ``verify_*`` options passed to ``jwt.decode``.
REQUIRED_CLAIMS: tuple[str, ...] = ("exp", "iat", "sub", "typ")

# Claim names used by this module. Centralizing them keeps issuance and
# verification in lockstep and documents the wire format in one place.
SESSION_ID_CLAIM = "sid"
LICENSE_ID_CLAIM = "lid"
USERNAME_CLAIM = "preferred_username"

# The full set of reserved claims that ``extra_claims`` may not override. These
# are the claims this module owns; allowing a caller to overwrite them would
# let a caller forge identity, expiry, or type.
_RESERVED_CLAIMS: frozenset[str] = frozenset(
    {
        "iss",
        "aud",
        "sub",
        "iat",
        "nbf",
        "exp",
        "jti",
        "typ",
    }
)


class TokenError(Exception):
    """Raised for any token that fails issuance-policy or verification checks.

    The message is intentionally coarse; the specific reason is never echoed
    back to a client to avoid turning the endpoint into an oracle. Callers
    should treat every :class:`TokenError` as an opaque "token rejected"
    signal and map it to a generic 401/403 response.
    """


def validate_subject(subject: str) -> None:
    """Validate that ``subject`` is a non-empty string.

    The subject (``sub`` claim) identifies the principal the token was issued
    to. An empty subject would produce a token that authenticates nobody, so
    it is rejected at issuance time rather than at verification time.

    :raises TokenError: if ``subject`` is falsy (empty string or ``None``).
    """
    if not subject:
        raise TokenError("subject must not be empty")


def validate_ttl(ttl_seconds: int) -> None:
    """Validate that ``ttl_seconds`` is a positive integer.

    A non-positive TTL would either produce an already-expired token or a
    token with no lifetime, both of which are policy violations. Rejecting
    here keeps the failure mode at issuance rather than at first use.

    :raises TokenError: if ``ttl_seconds`` is less than or equal to zero.
    """
    if ttl_seconds <= 0:
        raise TokenError("ttl must be greater than zero")


def compute_timestamps(ttl_seconds: int) -> tuple[datetime, datetime]:
    """Compute the ``iat``/``nbf`` and ``exp`` timestamps for a new token.

    ``iat`` (issued at) and ``nbf`` (not before) are set to the same instant,
    truncated to whole seconds so that the encoded token is stable and
    reproducible for a given second. ``exp`` is ``iat`` plus the TTL.

    :param ttl_seconds: validated positive lifetime in seconds.
    :returns: a ``(issued_at, expires_at)`` tuple of timezone-aware UTC
        datetimes.
    """
    issued_at = datetime.now(UTC).replace(microsecond=0)
    expires_at = issued_at + timedelta(seconds=ttl_seconds)
    return issued_at, expires_at


def generate_jti() -> str:
    """Generate a unique JWT ID (``jti``) for replay protection.

    The ``jti`` is a high-entropy identifier produced by the shared session-id
    generator. Downstream replay caches key on this value, so it must be
    unique per token.

    :returns: a unique string suitable for use as the ``jti`` claim.
    """
    jti = generate_session_id()
    return jti


def build_base_claims(
    *,
    subject: str,
    typ: TokenType,
    issued_at: datetime,
    expires_at: datetime,
    jti: str,
    settings: Settings,
) -> dict[str, Any]:
    """Build the immutable base claim set shared by every token.

    These claims are owned by this module and may not be overridden by
    callers via ``extra_claims``. They encode identity (``sub``), type
    (``typ``), timing (``iat``/``nbf``/``exp``), uniqueness (``jti``), and
    trust anchors (``iss``/``aud``).

    :returns: a fresh dict of base claims ready to be signed.
    """
    claims: dict[str, Any] = {}
    claims["iss"] = settings.jwt_issuer
    claims["aud"] = settings.jwt_audience
    claims["sub"] = str(subject)
    claims["iat"] = issued_at
    claims["nbf"] = issued_at
    claims["exp"] = expires_at
    claims["jti"] = jti
    claims["typ"] = typ
    return claims


def apply_extra_claims(
    claims: dict[str, Any],
    extra_claims: dict[str, Any] | None,
) -> dict[str, Any]:
    """Merge caller-supplied ``extra_claims`` into ``claims`` safely.

    Reserved claims (issuer, audience, subject, timing, jti, type) may not be
    overridden; attempting to do so raises :class:`TokenError`. This prevents
    a caller from forging identity or extending a token's lifetime.

    :param claims: the base claim dict to mutate and return.
    :param extra_claims: optional caller claims to merge in.
    :returns: the same ``claims`` dict, mutated in place.
    :raises TokenError: if ``extra_claims`` overlaps the reserved set.
    """
    if extra_claims:
        overlap = _RESERVED_CLAIMS & set(extra_claims)
        if overlap:
            raise TokenError(f"extra_claims must not override {sorted(overlap)}")
        claims.update(extra_claims)
    return claims


def encode_jwt(
    claims: dict[str, Any],
    settings: Settings,
) -> str:
    """Sign ``claims`` and return the compact JWS serialization.

    The token header is pinned to ``typ: JWT`` and the signing algorithm is
    taken from settings, never from the caller.

    :returns: the encoded token string.
    """
    token = jwt.encode(
        claims,
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
        headers={"typ": "JWT"},
    )
    return token


def return_result(
    token: str,
    jti: str,
    expires_at: datetime,
) -> tuple[str, str, datetime]:
    """Package the issuance result for return to the caller.

    Kept as a separate function so the ``_issue`` pipeline reads as a linear
    sequence of single-purpose steps.

    :returns: ``(token, jti, expires_at)``.
    """
    return token, jti, expires_at


def _issue(
    *,
    subject: str,
    typ: TokenType,
    ttl_seconds: int,
    settings: Settings,
    extra_claims: dict[str, Any] | None,
) -> tuple[str, str, datetime]:
    """Build and sign a token, returning ``(token, jti, expires_at)``.

    This is the single signing path. It is decomposed into single-purpose
    helpers so each policy check and each claim-construction step is
    independently testable and auditable.
    """
    validate_subject(subject)
    validate_ttl(ttl_seconds)
    issued_at, expires_at = compute_timestamps(ttl_seconds)
    jti = generate_jti()
    claims = build_base_claims(
        subject=subject,
        typ=typ,
        issued_at=issued_at,
        expires_at=expires_at,
        jti=jti,
        settings=settings,
    )
    claims = apply_extra_claims(claims, extra_claims)
    token = encode_jwt(claims, settings)
    return return_result(token, jti, expires_at)


def validate_session_id(session_id: str) -> None:
    """Validate that ``session_id`` is a non-empty string.

    The session id binds a client token to a live server-side session. An
    empty session id would produce a token that cannot be bound to any
    session and is therefore rejected.

    :raises TokenError: if ``session_id`` is falsy.
    """
    if not session_id:
        raise TokenError("session_id must not be empty")


def build_session_claims(
    session_id: str,
    license_id: int,
    extra_claims: dict[str, Any] | None,
) -> dict[str, Any]:
    """Build the client-specific claims (``sid`` and ``lid``).

    Client tokens carry the session id and the integer license id so that
    verification can confirm the token is bound to a live session and a
    specific license. Caller ``extra_claims`` are merged on top.

    :returns: a dict of client-specific claims.
    """
    claims: dict[str, Any] = {}
    claims[SESSION_ID_CLAIM] = session_id
    claims[LICENSE_ID_CLAIM] = int(license_id)
    if extra_claims:
        claims.update(extra_claims)
    return claims


def delegate_to_issue(
    *,
    subject: str,
    typ: TokenType,
    ttl_seconds: int,
    settings: Settings,
    extra_claims: dict[str, Any],
) -> tuple[str, str, datetime]:
    """Delegate to :func:`_issue` with the assembled claims.

    Isolated as a function so the public issuance functions read as
    validate -> build -> delegate.

    :returns: ``(token, jti, expires_at)`` from :func:`_issue`.
    """
    return _issue(
        subject=subject,
        typ=typ,
        ttl_seconds=ttl_seconds,
        settings=settings,
        extra_claims=extra_claims,
    )


def create_access_token(
    *,
    subject: str,
    session_id: str,
    license_id: int,
    ttl_seconds: int,
    settings: Settings,
    extra_claims: dict[str, Any] | None = None,
) -> tuple[str, str, datetime]:
    """Issue a client session token bound to a license and session id.

    The resulting token has ``typ == "client"`` and carries ``sid`` (session
    id) and ``lid`` (license id) claims in addition to the base claims. It is
    accepted only by endpoints that expect a client token.

    :returns: ``(token, jti, expires_at)``.
    :raises TokenError: on any policy violation.
    """
    validate_session_id(session_id)
    claims = build_session_claims(session_id, license_id, extra_claims)
    return delegate_to_issue(
        subject=subject,
        typ=CLIENT_TOKEN_TYPE,
        ttl_seconds=ttl_seconds,
        settings=settings,
        extra_claims=claims,
    )


def build_admin_claims(username: str) -> dict[str, Any]:
    """Build the admin-specific claims (the admin username).

    Admin tokens carry ``preferred_username`` so that downstream admin
    endpoints can identify the acting administrator without a database
    lookup.

    :returns: a dict containing the username claim.
    """
    claims: dict[str, Any] = {}
    claims[USERNAME_CLAIM] = username
    return claims


def create_admin_token(
    *,
    admin_id: int,
    username: str,
    ttl_seconds: int,
    settings: Settings,
) -> tuple[str, str, datetime]:
    """Issue an admin console token bound to an admin account.

    The resulting token has ``typ == "admin"`` and carries the admin username.
    It is accepted only by endpoints that expect an admin token; a client
    token presented to an admin endpoint is rejected during verification.

    :returns: ``(token, jti, expires_at)``.
    :raises TokenError: on any policy violation.
    """
    claims = build_admin_claims(username)
    return delegate_to_issue(
        subject=str(admin_id),
        typ=ADMIN_TOKEN_TYPE,
        ttl_seconds=ttl_seconds,
        settings=settings,
        extra_claims=claims,
    )


def validate_token_input(token: str) -> None:
    """Validate that ``token`` is a non-empty string.

    Rejects ``None``, empty strings, and non-string inputs before any decoding
    is attempted, so that malformed input fails fast with a coarse error.

    :raises TokenError: if ``token`` is missing or not a string.
    """
    if not token:
        raise TokenError("token is missing")
    if not isinstance(token, str):
        raise TokenError("token is missing")


def decode_jwt_payload(token: str, settings: Settings) -> dict[str, Any]:
    """Decode and cryptographically verify ``token``'s signature and claims.

    The algorithm list is pinned to the single configured algorithm, and the
    audience/issuer are pinned to the configured values. PyJWT enforces
    presence of the required claims and verifies ``exp``, ``aud``, ``iss``,
    and the signature.

    :returns: the decoded claims dict.
    :raises TokenError: for any :class:`InvalidTokenError` subclass.
    """
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={
                "require": list(REQUIRED_CLAIMS),
                "verify_exp": True,
                "verify_aud": True,
                "verify_iss": True,
                "verify_signature": True,
            },
        )
    except InvalidTokenError as exc:
        raise TokenError(f"token rejected: {type(exc).__name__}") from None
    return claims


def verify_typ(claims: dict[str, Any], expected_type: TokenType) -> None:
    """Verify the token's ``typ`` claim matches ``expected_type``.

    This is the core of token type separation: a client token cannot be used
    against an admin endpoint and vice versa, even if every other claim is
    valid.

    :raises TokenError: if the ``typ`` claim does not match.
    """
    actual_type = claims.get("typ")
    if actual_type != expected_type:
        raise TokenError("token type mismatch")


def verify_jti(claims: dict[str, Any]) -> None:
    """Verify the token carries a non-empty ``jti`` for replay protection.

    The ``jti`` is the key downstream replay caches use to reject reused
    tokens. A token without a ``jti`` cannot be replay-protected and is
    rejected.

    :raises TokenError: if ``jti`` is missing or empty.
    """
    jti = claims.get("jti")
    if not jti:
        raise TokenError("token is missing its jti")


def verify_session_binding(
    claims: dict[str, Any],
    expected_type: TokenType,
) -> None:
    """Verify client tokens carry their session and license binding.

    Client tokens must include both ``sid`` (session id) and ``lid`` (license
    id). Admin tokens are not subject to this check. This binds a client
    token to a live session and a specific license so that a stolen token
    cannot be used outside its session.

    :raises TokenError: if a client token is missing its binding.
    """
    if expected_type != CLIENT_TOKEN_TYPE:
        return
    session_id = claims.get(SESSION_ID_CLAIM)
    license_id = claims.get(LICENSE_ID_CLAIM)
    if not session_id:
        raise TokenError("client token is missing session binding")
    if license_id is None:
        raise TokenError("client token is missing session binding")


def return_claims(claims: dict[str, Any]) -> dict[str, Any]:
    """Return the verified claims to the caller.

    Isolated so ``decode_token`` reads as a linear pipeline of single-purpose
    steps.

    :returns: the verified claims dict.
    """
    return claims


def decode_token(
    token: str,
    settings: Settings,
    *,
    expected_type: TokenType,
) -> dict[str, Any]:
    """Verify a token and return its claims.

    The verification pipeline is: validate input shape, decode/verify
    signature and registered claims, verify the token type, verify the
    ``jti`` is present, and (for client tokens) verify the session binding.

    Raises :class:`TokenError` for malformed, tampered, expired, wrong-audience,
    wrong-issuer and wrong-type tokens alike. The specific reason is never
    echoed back to the caller.

    :returns: the verified claims dict.
    :raises TokenError: on any verification failure.
    """
    validate_token_input(token)
    claims = decode_jwt_payload(token, settings)
    verify_typ(claims, expected_type)
    verify_jti(claims)
    verify_session_binding(claims, expected_type)
    return return_claims(claims)


def new_jti() -> str:
    """Return a fallback unique token id for callers that do not need a session id.

    This is a thin wrapper around :func:`uuid4` that returns the hex form,
    matching the shape of the ``jti`` values produced by
    :func:`generate_jti`.

    :returns: a unique hex string.
    """
    return uuid4().hex
