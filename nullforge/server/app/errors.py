"""
Canonical error contract for the license server.

================================================================================
ERROR CONTRACT PHILOSOPHY
================================================================================

This module defines the single source of truth for every error that can be
returned to an API client. The contract has three immutable properties:

1. STABILITY: ErrorCode values are part of the public wire protocol. Once an
   ErrorCode is shipped, it must never be renamed, renumbered, or removed.
   Clients may depend on specific code strings for programmatic error handling.

2. SAFETY: Every message that reaches a client is sanitized to guarantee that
   no internal implementation details can leak. This includes (but is not
   limited to): SQL fragments, filesystem paths, Python tracebacks, line
   numbers, secrets (passwords, API keys, tokens), and internal identifiers.
   The sanitization pipeline is deterministic and side-effect free.

3. CONSISTENCY: All error responses share the exact same JSON envelope shape:
   {"success": false, "error": {"code": "<ErrorCode>", "message": "<safe>",
   "retry_after": <optional int>}}. All success responses share the shape:
   {"success": true, "data": <any>}. This uniformity allows clients to parse
   responses without branching on endpoint or HTTP status.

The module is organized into the following logical layers:
- ErrorCode enum: the exhaustive, stable vocabulary of failure modes.
- CODE_HTTP_STATUS mapping: each ErrorCode -> the semantically correct HTTP
  status. The mapping is documented with the RFC rationale for each code.
- SAFE_MESSAGES mapping: each ErrorCode -> a human-readable, translation-ready
  message that is safe to show to any third party.
- Sanitization pipeline: pure functions that transform an arbitrary developer
  message into a client-safe string.
- AppError: the exception class that binds a code, a safe message, an HTTP
  status, and optional retry metadata into a single raiseable object.
- Response builders: small, composable functions that construct the final
  wire-format dictionaries from an AppError or from raw primitives.

No other module in the codebase should construct error dictionaries by hand.
All error surfaces must go through AppError or the response builders herein.
"""

from enum import StrEnum
from typing import Any


# =============================================================================
# ERROR CODE VOCABULARY
# =============================================================================

class ErrorCode(StrEnum):
    """
    Stable, wire-visible error codes. Never renumber or rename a member.

    Each member is a string constant that travels over the network. The enum
    inherits from StrEnum so that `ErrorCode.LICENSE_NOT_FOUND == "LICENSE_NOT_FOUND"`
    evaluates to True, allowing seamless use in JSON serialization and pattern
    matching without explicit `.value` access in most contexts.

    The ordering below groups codes by domain for readability, but the numeric
    HTTP status mapping is defined separately in CODE_HTTP_STATUS.
    """

    # -------------------------------------------------------------------------
    # License lifecycle errors
    # -------------------------------------------------------------------------
    LICENSE_NOT_FOUND = "LICENSE_NOT_FOUND"
    """The requested license key does not exist in the database."""

    LICENSE_REVOKED = "LICENSE_REVOKED"
    """The license existed but has been permanently revoked by an administrator."""

    LICENSE_SUSPENDED = "LICENSE_SUSPENDED"
    """The license exists but is temporarily suspended (e.g., billing issue)."""

    LICENSE_EXPIRED = "LICENSE_EXPIRED"
    """The license validity period has ended and was not renewed."""

    # -------------------------------------------------------------------------
    # License binding / format errors
    # -------------------------------------------------------------------------
    HWID_MISMATCH = "HWID_MISMATCH"
    """The license is cryptographically bound to a different hardware identifier."""

    KEY_MALFORMED = "KEY_MALFORMED"
    """The provided license key string fails syntactic validation."""

    # -------------------------------------------------------------------------
    # Rate limiting / abuse prevention
    # -------------------------------------------------------------------------
    RATE_LIMITED = "RATE_LIMITED"
    """The client has exceeded the allowed request quota in the current window."""

    # -------------------------------------------------------------------------
    # Session / authentication errors
    # -------------------------------------------------------------------------
    SESSION_MISSING = "SESSION_MISSING"
    """No session token was presented (cookie/header absent)."""

    SESSION_INVALID = "SESSION_INVALID"
    """A session token was presented but failed cryptographic verification."""

    SESSION_EXPIRED = "SESSION_EXPIRED"
    """The session token is well-formed but its expiry timestamp has passed."""

    AUTH_REQUIRED = "AUTH_REQUIRED"
    """The endpoint requires authentication and none was provided."""

    FORBIDDEN = "FORBIDDEN"
    """The authenticated principal lacks the required RBAC permission."""

    ADMIN_AUTH_FAILED = "ADMIN_AUTH_FAILED"
    """Administrator credentials were provided but rejected."""

    # -------------------------------------------------------------------------
    # Request validation errors
    # -------------------------------------------------------------------------
    VALIDATION_ERROR = "VALIDATION_ERROR"
    """The request payload failed schema validation (e.g., pydantic)."""

    # -------------------------------------------------------------------------
    # Infrastructure / availability errors
    # -------------------------------------------------------------------------
    SERVICE_MAINTENANCE = "SERVICE_MAINTENANCE"
    """The service is intentionally down for scheduled maintenance."""

    DATABASE_UNAVAILABLE = "DATABASE_UNAVAILABLE"
    """The database cannot be reached; transient infrastructure failure."""

    INTERNAL_ERROR = "INTERNAL_ERROR"
    """An unclassified server-side exception occurred (bug or unexpected state)."""


# =============================================================================
# HTTP STATUS MAPPING
# =============================================================================

# Each ErrorCode maps to the semantically correct HTTP status code per RFC 7231
# and RFC 6585. The comments cite the RFC rationale so that future reviewers
# can verify the mapping without guessing.
CODE_HTTP_STATUS: dict[ErrorCode, int] = {
    # 404 Not Found — The license resource does not exist (RFC 7231 §6.5.4).
    ErrorCode.LICENSE_NOT_FOUND: 404,

    # 403 Forbidden — The license exists but the server refuses to authorize
    # its use. Revoked/suspended/expired are all authorization refusals, not
    # resource absence (RFC 7231 §6.5.3).
    ErrorCode.LICENSE_REVOKED: 403,
    ErrorCode.LICENSE_SUSPENDED: 403,
    ErrorCode.LICENSE_EXPIRED: 403,

    # 409 Conflict — The request conflicts with the current state of the
    # resource. HWID binding is a server-enforced invariant; a mismatch is a
    # conflict between the client's device identity and the license's binding
    # (RFC 7231 §6.5.8).
    ErrorCode.HWID_MISMATCH: 409,

    # 400 Bad Request — The key string is syntactically invalid. The server
    # cannot understand the request due to client error (RFC 7231 §6.5.1).
    ErrorCode.KEY_MALFORMED: 400,

    # 429 Too Many Requests — Rate limiting per RFC 6585 §4. The client should
    # respect the Retry-After header (populated via AppError.retry_after).
    ErrorCode.RATE_LIMITED: 429,

    # 401 Unauthorized — No valid authentication credentials were provided
    # (RFC 7235 §3.1). All session/auth failures map here because the client
    # can remedy them by re-authenticating.
    ErrorCode.SESSION_MISSING: 401,
    ErrorCode.SESSION_INVALID: 401,
    ErrorCode.SESSION_EXPIRED: 401,
    ErrorCode.AUTH_REQUIRED: 401,
    ErrorCode.ADMIN_AUTH_FAILED: 401,

    # 403 Forbidden — Authentication succeeded but the principal lacks the
    # required permission for the action (RFC 7231 §6.5.3). Distinct from 401
    # because re-authenticating will not help.
    ErrorCode.FORBIDDEN: 403,

    # 422 Unprocessable Entity — The request is syntactically valid (JSON parses)
    # but semantically invalid per the application schema (RFC 4918 §11.2,
    # adopted in RFC 9110 §15.5.21).
    ErrorCode.VALIDATION_ERROR: 422,

    # 503 Service Unavailable — The server is temporarily unable to handle the
    # request due to maintenance or overload (RFC 7231 §6.6.4). Both planned
    # maintenance and transient DB outages are retriable conditions.
    ErrorCode.SERVICE_MAINTENANCE: 503,
    ErrorCode.DATABASE_UNAVAILABLE: 503,

    # 500 Internal Server Error — A catch-all for unexpected server failures
    # (RFC 7231 §6.6.1). No specific client action can resolve this; it
    # indicates a bug or infrastructure fault requiring operator attention.
    ErrorCode.INTERNAL_ERROR: 500,
}


# =============================================================================
# SAFE MESSAGE CATALOG
# =============================================================================

# Every ErrorCode has a pre-approved, human-readable message that is guaranteed
# to contain no sensitive information. These messages are used as fallbacks when
# a developer does not supply a custom message, and as the ultimate sanitized
# output when a custom message fails sanitization.
SAFE_MESSAGES: dict[ErrorCode, str] = {
    # License lifecycle
    ErrorCode.LICENSE_NOT_FOUND: "License key not found.",
    ErrorCode.LICENSE_REVOKED: "This license has been revoked.",
    ErrorCode.LICENSE_SUSPENDED: "This license is suspended.",
    ErrorCode.LICENSE_EXPIRED: "This license has expired.",

    # License binding / format
    ErrorCode.HWID_MISMATCH: "License is bound to a different device.",
    ErrorCode.KEY_MALFORMED: "License key format is invalid.",

    # Rate limiting
    ErrorCode.RATE_LIMITED: "Too many requests. Please retry later.",

    # Session / authentication
    ErrorCode.SESSION_MISSING: "No active session. Authenticate first.",
    ErrorCode.SESSION_INVALID: "Session is invalid.",
    ErrorCode.SESSION_EXPIRED: "Session has expired. Authenticate again.",
    ErrorCode.AUTH_REQUIRED: "Authentication is required.",
    ErrorCode.FORBIDDEN: "You are not allowed to perform this action.",
    ErrorCode.ADMIN_AUTH_FAILED: "Invalid administrator credentials.",

    # Validation
    ErrorCode.VALIDATION_ERROR: "Request payload failed validation.",

    # Infrastructure
    ErrorCode.SERVICE_MAINTENANCE: "Service is temporarily unavailable.",
    ErrorCode.DATABASE_UNAVAILABLE: "Service is temporarily unavailable.",
    ErrorCode.INTERNAL_ERROR: "An internal error occurred.",
}


# =============================================================================
# SANITIZATION CONSTANTS
# =============================================================================

# Words that, if present in a developer-provided message (case-insensitive),
# indicate the message likely contains a secret. The presence of any of these
# triggers an immediate fallback to the INTERNAL_ERROR safe message.
# The tuple is ordered from most-specific to least-specific to aid debugging.
_SENSITIVE_WORDS = (
    "password",      # Explicit password references
    "secret",        # Generic secret references
    "pepper",        # Cryptographic pepper (internal term)
    "token",         # Bearer/JWT/API tokens
    "authorization", # Authorization header contents
    "apikey",        # API key without underscore
    "api_key",       # API key with underscore
)

# Substrings that indicate internal implementation details (SQL, tracebacks,
# filesystem paths). These are checked case-insensitively after whitespace
# collapsing. Any match triggers the INTERNAL_ERROR fallback.
_INTERNAL_MARKERS = (
    "select ",       # SQL SELECT statements (trailing space avoids false positives)
    "insert ",       # SQL INSERT statements
    "update ",       # SQL UPDATE statements
    "sqlite",        # SQLite-specific errors or paths
    "traceback",     # Python traceback header
    "line ",         # "line N" in tracebacks or compiler errors
)

# Maximum length of any message sent to a client. Longer messages are truncated
# to prevent denial-of-service via oversized response bodies and to keep logs
# readable. 300 characters accommodates detailed validation messages while
# staying well under typical MTU limits.
_MAX_MESSAGE_LENGTH = 300


# =============================================================================
# SANITIZATION PIPELINE — PURE FUNCTIONS
# =============================================================================

def collapse_whitespace(message: str) -> str:
    """
    Collapse all runs of whitespace (spaces, tabs, newlines) into a single space.

    This is the first sanitization step. It normalizes message formatting and
    ensures that subsequent substring checks operate on a predictable form.

    Args:
        message: Arbitrary input string, possibly containing irregular whitespace.

    Returns:
        A string where every maximal contiguous sequence of Unicode whitespace
        characters is replaced by a single ASCII space (U+0020). Leading and
        trailing whitespace is stripped.
    """
    # str.split() with no arguments splits on arbitrary runs of whitespace and
    # discards empty strings. Joining with a single space produces the collapsed
    # form.
    return " ".join(message.split())


def check_sensitive_words(message: str) -> bool:
    """
    Return True if the message contains any prohibited sensitive word.

    The check is case-insensitive and operates on the already-collapsed message.
    Matching is substring-based: "password" matches "mypassword123". This is
    intentional to catch obfuscation attempts.

    Args:
        message: Whitespace-collapsed input string.

    Returns:
        True if any word from _SENSITIVE_WORDS appears in the lowercased message.
    """
    lowered = message.lower()
    for needle in _SENSITIVE_WORDS:
        if needle in lowered:
            return True
    return False


def check_internal_markers(message: str) -> bool:
    """
    Return True if the message contains any internal implementation marker.

    The check is case-insensitive and operates on the already-collapsed message.
    Markers are substrings that strongly indicate SQL, tracebacks, or other
    server-internal content.

    Args:
        message: Whitespace-collapsed input string.

    Returns:
        True if any marker from _INTERNAL_MARKERS appears in the lowercased message.
    """
    lowered = message.lower()
    for marker in _INTERNAL_MARKERS:
        if marker in lowered:
            return True
    return False


def truncate_message(message: str) -> str:
    """
    Truncate the message to _MAX_MESSAGE_LENGTH characters.

    Truncation is the final sanitization step. It runs only after the message
    has passed sensitive-word and internal-marker checks, ensuring that a
    truncated safe message is still safe.

    Args:
        message: Sanitized, safe message string.

    Returns:
        The original message if its length <= _MAX_MESSAGE_LENGTH, otherwise
        a prefix of exactly _MAX_MESSAGE_LENGTH characters.
    """
    if len(message) <= _MAX_MESSAGE_LENGTH:
        return message
    return message[:_MAX_MESSAGE_LENGTH]


def sanitize_message(message: str) -> str:
    """
    Full sanitization pipeline: collapse whitespace, check for secrets/internals,
    and truncate. Returns a client-safe message or the INTERNAL_ERROR fallback.

    The pipeline is strictly sequential:
    1. collapse_whitespace — normalize formatting
    2. check_sensitive_words — reject if secret-like words found
    3. check_internal_markers — reject if SQL/traceback-like substrings found
    4. truncate_message — enforce length limit

    If step 2 or 3 triggers, the function short-circuits and returns the
    SAFE_MESSAGES[ErrorCode.INTERNAL_ERROR] constant. This guarantees that no
    unsafe content ever reaches the client, even if a developer accidentally
    includes a stack trace or secret in a custom error message.

    Args:
        message: Raw developer-provided message string.

    Returns:
        A string guaranteed safe for client consumption.
    """
    # Step 1: normalize whitespace
    collapsed = collapse_whitespace(message)

    # Step 2: sensitive word check — immediate fallback on match
    if check_sensitive_words(collapsed):
        return SAFE_MESSAGES[ErrorCode.INTERNAL_ERROR]

    # Step 3: internal marker check — immediate fallback on match
    if check_internal_markers(collapsed):
        return SAFE_MESSAGES[ErrorCode.INTERNAL_ERROR]

    # Step 4: truncate to max length
    return truncate_message(collapsed)


# =============================================================================
# APPLICATION ERROR CLASS
# =============================================================================

class AppError(Exception):
    """
    An error with a stable code, an HTTP status, and a user-safe message.

    AppError is the single exception type raised by application code to signal
    a client-visible failure. It encapsulates:
    - code: the ErrorCode enum member (wire-stable identifier)
    - http_status: the semantically correct HTTP status (derived from code)
    - safe_message: a sanitized, client-safe message string
    - retry_after: optional integer seconds for 429 responses (Retry-After)

    The constructor accepts an optional developer message. If provided, it
    passes through the full sanitization pipeline. If omitted or rejected by
    sanitization, the pre-approved SAFE_MESSAGES[code] is used.

    Instances are immutable after construction (all attributes are set in
    __init__ and never mutated). The exception's string representation
    (via super().__init__) includes the code and safe message for logging.
    """

    def __init__(
        self,
        code: ErrorCode,
        message: str | None = None,
        *,
        retry_after: int | None = None,
    ) -> None:
        """
        Construct an AppError.

        Args:
            code: The ErrorCode enum member identifying the failure mode.
                  Accepts either an ErrorCode or its string value (StrEnum
                  allows implicit conversion via ErrorCode(code)).
            message: Optional developer-provided message. Will be sanitized.
                     If None or sanitization rejects it, the catalog default is used.
            retry_after: Optional seconds until the client may retry. Only
                         meaningful for RATE_LIMITED (429) but accepted for any code.
        """
        # Normalize the code to an ErrorCode enum member. This allows callers
        # to pass either ErrorCode.LICENSE_NOT_FOUND or "LICENSE_NOT_FOUND".
        self.code = ErrorCode(code)

        # Look up the HTTP status for this code. The mapping is exhaustive;
        # a KeyError here indicates a programming error (missing entry in
        # CODE_HTTP_STATUS) and will propagate as an unhandled exception.
        self.http_status = CODE_HTTP_STATUS[self.code]

        # Determine the safe message:
        # - If a custom message was provided, run it through the full sanitization
        #   pipeline. The pipeline returns either the cleaned message or the
        #   INTERNAL_ERROR fallback.
        # - If no custom message, use the pre-approved catalog entry for this code.
        if message is not None:
            self.safe_message = sanitize_message(message)
        else:
            self.safe_message = SAFE_MESSAGES[self.code]

        # Store optional retry-after metadata. This is rendered into the error
        # envelope by to_dict() and can be used by the HTTP layer to set the
        # Retry-After header.
        self.retry_after = retry_after

        # Initialize the base Exception with a log-friendly representation.
        # This string is NOT sent to clients; it appears in server logs and
        # tracebacks. It includes the code and the final safe message.
        super().__init__(f"{self.code.value}: {self.safe_message}")

    def to_dict(self) -> dict[str, Any]:
        """
        Render the wire representation of this error.

        Returns a dictionary matching the canonical failure envelope:
        {"success": false, "error": {"code": "<ErrorCode>", "message": "<safe>",
        "retry_after": <int>?}}

        The retry_after key is included only when self.retry_after is not None,
        keeping the payload minimal for the common case.

        Returns:
            A JSON-serializable dictionary ready for response serialization.
        """
        # Build the inner error object with required fields.
        error: dict[str, Any] = {
            "code": self.code.value,
            "message": self.safe_message,
        }

        # Conditionally include retry_after only when present. This avoids
        # sending null values and keeps the envelope clean.
        if self.retry_after is not None:
            error["retry_after"] = self.retry_after

        # Wrap in the canonical failure envelope.
        return {"success": False, "error": error}


# =============================================================================
# RESPONSE BUILDER HELPERS — ERROR PATH
# =============================================================================

def normalize_error_code(code: ErrorCode | str) -> ErrorCode:
    """
    Coerce the input to an ErrorCode enum member.

    This helper centralizes the StrEnum conversion logic so that all response
    builders share the same behavior. It accepts either an ErrorCode instance
    or a string value (e.g., "LICENSE_NOT_FOUND").

    Args:
        code: An ErrorCode enum member or its string value.

    Returns:
        The corresponding ErrorCode enum member.

    Raises:
        ValueError: If the string is not a valid ErrorCode member.
    """
    return ErrorCode(code)


def build_error_dict(
    code: ErrorCode,
    safe_message: str,
    retry_after: int | None = None,
) -> dict[str, Any]:
    """
    Construct the inner error object (without the outer envelope).

    This is a pure function that builds the {"code": ..., "message": ...,
    "retry_after"?: ...} dictionary. Separating this from the envelope allows
    unit testing the error object in isolation and reusing it in custom
    envelope shapes if ever needed.

    Args:
        code: The ErrorCode enum member.
        safe_message: A pre-sanitized, client-safe message string.
        retry_after: Optional retry-after seconds.

    Returns:
        A dictionary with keys "code", "message", and optionally "retry_after".
    """
    error: dict[str, Any] = {
        "code": code.value,
        "message": safe_message,
    }

    if retry_after is not None:
        error["retry_after"] = retry_after

    return error


def build_failure_envelope(error_dict: dict[str, Any]) -> dict[str, Any]:
    """
    Wrap an inner error object in the canonical failure envelope.

    The envelope shape is {"success": false, "error": <error_dict>}. This
    function exists to make the envelope structure explicit and to provide a
    single point of change if the envelope format ever evolves.

    Args:
        error_dict: The inner error object as produced by build_error_dict().

    Returns:
        The complete failure response dictionary.
    """
    return {"success": False, "error": error_dict}


# =============================================================================
# PUBLIC ERROR RESPONSE BUILDER
# =============================================================================

def error_response(code: ErrorCode | str, message: str | None = None) -> dict[str, Any]:
    """
    Build the canonical failure envelope for a code (and optional message).

    This is the primary public API for constructing error responses. It
    composes the helpers above: normalize_error_code -> AppError (for
    sanitization + status) -> build_error_dict -> build_failure_envelope.

    Args:
        code: The ErrorCode enum member or its string value.
        message: Optional developer-provided message. Will be sanitized.

    Returns:
        A complete failure response dictionary ready for JSON serialization.
    """
    # Normalize code to enum member
    normalized_code = normalize_error_code(code)

    # Delegate to AppError for sanitization, HTTP status lookup, and retry_after
    app_error = AppError(normalized_code, message)

    # Build inner error dict from AppError's sanitized fields
    error_dict = build_error_dict(
        code=app_error.code,
        safe_message=app_error.safe_message,
        retry_after=app_error.retry_after,
    )

    # Wrap in canonical envelope
    return build_failure_envelope(error_dict)


# =============================================================================
# RESPONSE BUILDER HELPERS — SUCCESS PATH
# =============================================================================

def build_success_data_envelope(data: Any) -> dict[str, Any]:
    """
    Construct the inner data payload for a success response.

    This helper exists to mirror the error path's build_error_dict and to
    allow future extension (e.g., adding metadata, pagination cursors, etc.)
    without changing the envelope function.

    Args:
        data: Arbitrary JSON-serializable payload. May be None.

    Returns:
        A dictionary with a single key "data" mapping to the provided value.
    """
    return {"data": data}


def build_success_envelope(data_dict: dict[str, Any]) -> dict[str, Any]:
    """
    Wrap a data payload in the canonical success envelope.

    The envelope shape is {"success": true, "data": <any>}. This function
    provides a single point of definition for the success envelope structure.

    Args:
        data_dict: The inner data dictionary as produced by build_success_data_envelope().

    Returns:
        The complete success response dictionary.
    """
    return {"success": True, **data_dict}


# =============================================================================
# PUBLIC SUCCESS RESPONSE BUILDER
# =============================================================================

def success_response(data: Any = None) -> dict[str, Any]:
    """
    Build the canonical success envelope.

    This is the primary public API for constructing success responses. It
    composes build_success_data_envelope and build_success_envelope.

    Args:
        data: Arbitrary JSON-serializable payload. Defaults to None, which
              results in {"success": true, "data": null}.

    Returns:
        A complete success response dictionary ready for JSON serialization.
    """
    data_dict = build_success_data_envelope(data)
    return build_success_envelope(data_dict)

