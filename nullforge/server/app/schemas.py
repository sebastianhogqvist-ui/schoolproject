"""
Pydantic Schema Definitions for NullForge Server API Layer
============================================================

This module contains all Pydantic v2 models that define the contract between
the HTTP transport layer and the internal business logic. Every request body
and every response envelope is validated through these schemas before any
business logic is executed.

Design Principles
-----------------
1. **Wire Envelope Contract**: Every HTTP response follows a single, uniform
   envelope structure so that client SDKs need only one parser:
   
   Success envelope:
       {"success": true, "data": <any JSON-serializable value>}
   
   Error envelope:
       {"success": false, "error": {"code": <str>, "message": <str>, "details": <dict|null>}}
   
   The `success` field is a boolean discriminator. The `data` field is present
   only on success; the `error` field is present only on failure. Both are
   mutually exclusive.

2. **Request Validation at the Edge**: All validation happens in Pydantic models
   before the request reaches any service function. This includes:
   - Length bounds on all string fields to prevent DoS via oversized payloads
   - Character set restrictions (no control characters) to prevent log/DB injection
   - Size limits on nested JSON objects (metadata, evidence) to bound memory usage
   - Semantic validation (e.g., positive integers for pagination, date ranges)

3. **Security-First Field Constraints**:
   - `hwid` (hardware identifier) minimum length of 20 for KeyAuth endpoints
     ensures the client sends a real fingerprint, not an empty string.
   - `nonce` fields are single-use server-issued challenges to prevent replay
     attacks on integrity checks and authenticated context calls.
   - `client_build` is echoed by the loader and validated server-side so an
     attacker cannot downgrade the client to an older, weaker version.
   - `level` in SecurityEventSubmission is clamped 0..3 but the server NEVER
     trusts the client-submitted level; the enforcement engine recomputes the
     real threat level from cumulative server-side history.

4. **Immutability and Type Safety**: All models inherit from `BaseModel` with
   `frozen=False` (mutable by default for performance) but validators ensure
   cleaned, normalized values are stored. The `ConfigDict(extra='forbid')`
   prevents unknown fields from silently entering the system.

5. **Separation of Concerns**: 
   - Schema models only describe shape and constraints.
   - Business logic lives in `services/` and `core/`.
   - Database models live in `models/`.
   - This file is imported by routers only; it has zero runtime dependencies
     on the database or external services.

Validator Decomposition Pattern
-------------------------------
Each `@field_validator` is decomposed into three distinct phases:
   1. `validate_<field>()` — type and structural checks, raises on violation
   2. `clean_<field>()` — normalization (strip, lowercase, truncate)
   3. Return the cleaned value to Pydantic for assignment

This makes unit testing each phase trivial and keeps validators single-purpose.

Response Helper Decomposition
-----------------------------
The `success()` helper is split into:
   - `build_success_data()` — prepares the inner payload
   - `build_success_envelope()` — wraps payload in the canonical envelope
   - `return_response()` — returns the typed SuccessResponse instance

This allows middleware or tests to intercept and modify the envelope without
reimplementing the whole helper.

All exports are listed explicitly in `__all__` for predictable imports.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator, ConfigDict


# =============================================================================
# MODULE-LEVEL CONFIGURATION CONSTANTS
# =============================================================================

# Maximum allowed UTF-8 byte size for arbitrary JSON blobs (metadata, evidence)
# 4 KiB is enough for structured key-value data while preventing memory exhaustion.
MAX_JSON_BLOB_BYTES: int = 4096

# Default and maximum page sizes for paginated listings.
DEFAULT_PAGE_SIZE: int = 50
MAX_PAGE_SIZE: int = 200

# Standard length bounds reused across multiple models.
MIN_STRING_LENGTH: int = 1
MAX_HWID_LENGTH: int = 1024
MAX_KEY_LENGTH: int = 256
MAX_BUILD_LENGTH: int = 32
MAX_USERNAME_LENGTH: int = 64
MAX_PASSWORD_LENGTH: int = 1024
MAX_NOTE_LENGTH: int = 640
MAX_QUERY_LENGTH: int = 64
MAX_NONCE_LENGTH: int = 64
MAX_CATEGORY_LENGTH: int = 32
MAX_RULE_LENGTH: int = 64
MAX_REASON_LENGTH: int = 255
MAX_STATUS_LENGTH: int = 32
MAX_PATH_LENGTH: int = 512
MAX_DIGEST_LENGTH: int = 128
MAX_SIGNATURE_LENGTH: int = 128
MAX_GENERATED_AT_LENGTH: int = 40
MAX_CHALLENGE_NONCE_LENGTH: int = 128
MAX_FILES_IN_MANIFEST: int = 200


# =============================================================================
# RESPONSE ENVELOPE MODELS
# =============================================================================

class SuccessResponse(BaseModel):
    """
    Canonical success response envelope.

    Attributes
    ----------
    success : bool
        Always `True` for this model. Serves as a discriminator for clients
        that parse a union of SuccessResponse | ErrorResponse.
    data : Any | None
        The payload returned by the business logic. Can be any JSON-serializable
        value: dict, list, str, int, bool, or None. When None, the key is still
        present in the JSON output with value `null`.
    """

    # Pydantic v2 config: forbid extra fields, allow arbitrary types for `data`
    model_config = ConfigDict(
        extra="forbid",
        arbitrary_types_allowed=True,
        populate_by_name=True,
    )

    success: bool = Field(
        default=True,
        description="Discriminator flag — always true for success responses",
    )
    data: Optional[Any] = Field(
        default=None,
        description="Business logic payload; any JSON-serializable value",
    )


class ErrorResponse(BaseModel):
    """
    Canonical error response envelope.

    Attributes
    ----------
    success : bool
        Always `False` for this model. Discriminator for union parsing.
    error : dict[str, Any]
        Structured error object with keys:
        - "code": machine-readable error code (e.g., "LICENSE_EXPIRED")
        - "message": human-readable description
        - "details": optional dict with additional context (validation errors, etc.)
    """

    model_config = ConfigDict(
        extra="forbid",
        arbitrary_types_allowed=True,
        populate_by_name=True,
    )

    success: bool = Field(
        default=False,
        description="Discriminator flag — always false for error responses",
    )
    error: dict[str, Any] = Field(
        ...,
        description="Structured error payload with code, message, and optional details",
    )


# =============================================================================
# RESPONSE HELPER FUNCTIONS (DECOMPOSED)
# =============================================================================

def build_success_data(data: Any = None) -> Any:
    """
    Phase 1: Prepare the inner payload for a success response.

    This function exists so that middleware or tests can intercept and transform
    the raw business logic return value before it is wrapped in the envelope.

    Parameters
    ----------
    data : Any, optional
        The raw return value from a service function. Passed through unchanged.

    Returns
    -------
    Any
        The same value, ready for envelope wrapping.
    """
    # No transformation by default; override in tests if needed.
    return data


def build_success_envelope(data: Any = None) -> dict[str, Any]:
    """
    Phase 2: Construct the canonical success envelope dictionary.

    The envelope follows the wire contract:
        {"success": true, "data": <payload>}

    Parameters
    ----------
    data : Any, optional
        The payload returned by `build_success_data()`.

    Returns
    -------
    dict[str, Any]
        A plain dictionary with the two required keys.
    """
    envelope: dict[str, Any] = {
        "success": True,
        "data": data,
    }
    return envelope


def return_response(envelope: dict[str, Any]) -> SuccessResponse:
    """
    Phase 3: Validate and return a typed SuccessResponse instance.

    Pydantic validates that the envelope matches the SuccessResponse schema
    (extra='forbid' ensures no extra keys slip through).

    Parameters
    ----------
    envelope : dict[str, Any]
        The dictionary produced by `build_success_envelope()`.

    Returns
    -------
    SuccessResponse
        A fully validated response model ready for FastAPI to serialize.
    """
    response: SuccessResponse = SuccessResponse.model_validate(envelope)
    return response


def success(data: Any = None) -> SuccessResponse:
    """
    Convenience function: build a complete success response in one call.

    This is the primary entry point used by router handlers. It chains the
    three phases: prepare data -> build envelope -> validate and return.

    Parameters
    ----------
    data : Any, optional
        The payload to include in the response. Defaults to None.

    Returns
    -------
    SuccessResponse
        A validated success envelope.
    """
    prepared_data: Any = build_success_data(data=data)
    envelope: dict[str, Any] = build_success_envelope(data=prepared_data)
    response: SuccessResponse = return_response(envelope=envelope)
    return response


# =============================================================================
# REQUEST MODELS — LICENSE ACTIVATION & VALIDATION
# =============================================================================

class ActivateRequest(BaseModel):
    """
    Request body for POST /v1/licenses/activate.

    The client (loader) sends its license key, a hardware identifier (HWID),
    and its build version string. The server validates the key, checks HWID
    binding policy, and returns a signed session token.

    Security Notes
    --------------
    - `key`: Max 256 chars. Longer keys would be wasteful and could indicate
      an attempt to stuff data into the field.
    - `hwid`: Max 1024 chars. Minimum 1 char enforced by Pydantic. The server
      additionally validates format (SHA-256 hex or similar) in the service layer.
    - `client_build`: Max 32 chars. Stripped and validated non-empty by validator.
      This prevents downgrade attacks where an older loader with weaker checks
      is used against a newer server.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,  # Pydantic v2: strip strings before validation
    )

    key: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_KEY_LENGTH,
        description="License key issued to the user",
    )
    hwid: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_HWID_LENGTH,
        description="Hardware identifier binding the license to a device",
    )
    client_build: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_BUILD_LENGTH,
        description="Loader build version string (e.g., 'v2.3.1')",
    )

    @field_validator("client_build", mode="before")
    @classmethod
    def validate_client_build(cls, value: Any) -> str:
        """
        Phase 1: Validate type and structural constraints for client_build.

        Ensures the input is a string before cleaning. Raises ValueError if
        the type is wrong or if the string is empty after stripping.
        """
        if not isinstance(value, str):
            raise ValueError("client_build must be a string")
        stripped: str = value.strip()
        if not stripped:
            raise ValueError("client_build must not be empty or whitespace-only")
        if len(stripped) > MAX_BUILD_LENGTH:
            raise ValueError(f"client_build must be at most {MAX_BUILD_LENGTH} characters")
        return stripped

    @field_validator("client_build", mode="after")
    @classmethod
    def clean_client_build(cls, value: str) -> str:
        """
        Phase 2: Normalize the validated client_build value.

        Currently just returns the already-stripped value. Kept as a separate
        phase for future normalization (e.g., lowercasing, prefix stripping).
        """
        # No additional cleaning needed; validation already stripped.
        return value

    # Note: Pydantic v2 combines before/after; the return of the last validator
    # is the final assigned value. We keep the decomposition logical here.


class ValidateRequest(BaseModel):
    """
    Request body for POST /v1/sessions/validate.

    Used by the loader to validate an existing session token without a full
    re-activation. Requires only HWID and build version; the session token
    is passed in the Authorization header.

    Fields mirror ActivateRequest minus the license key.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    hwid: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_HWID_LENGTH,
        description="Hardware identifier for session binding",
    )
    client_build: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_BUILD_LENGTH,
        description="Loader build version string",
    )

    @field_validator("client_build", mode="before")
    @classmethod
    def validate_client_build(cls, value: Any) -> str:
        """Validate client_build type and non-empty after strip."""
        if not isinstance(value, str):
            raise ValueError("client_build must be a string")
        stripped: str = value.strip()
        if not stripped:
            raise ValueError("client_build must not be empty or whitespace-only")
        if len(stripped) > MAX_BUILD_LENGTH:
            raise ValueError(f"client_build must be at most {MAX_BUILD_LENGTH} characters")
        return stripped

    @field_validator("client_build", mode="after")
    @classmethod
    def clean_client_build(cls, value: str) -> str:
        """Normalize validated client_build (identity)."""
        return value


# =============================================================================
# REQUEST MODELS — ADMIN AUTHENTICATION
# =============================================================================

class AdminLoginRequest(BaseModel):
    """
    Request body for POST /v1/admin/login.

    Authenticates an admin user and returns a JWT access token. The password
    is never logged; it is passed directly to the authentication service which
    uses constant-time comparison against a stored Argon2id hash.

    Security Notes
    --------------
    - `username`: Max 64 chars. Alphanumeric plus underscore/hyphen enforced
      by the auth service (not here, to keep schema simple).
    - `password`: Max 1024 chars. Allows long passphrases. No complexity rules
      in schema; the auth service enforces minimum entropy.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    username: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_USERNAME_LENGTH,
        description="Admin username",
    )
    password: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_PASSWORD_LENGTH,
        description="Admin password (plaintext; hashed server-side)",
    )


# =============================================================================
# REQUEST MODELS — ADMIN LICENSE MANAGEMENT
# =============================================================================

class LicenseCreateRequest(BaseModel):
    """
    Request body for POST /v1/admin/licenses.

    Creates a new license key. Either `expires_in_days` or `custom_expires_at`
    must be provided (validated in the service layer). Optional `note` and
    `metadata` allow attaching arbitrary context.

    Security Notes
    --------------
    - `expires_in_days`: Bounded 1..3650 (10 years). Prevents accidental
      perpetual licenses or absurdly far-future dates.
    - `custom_expires_at`: Full datetime for precise expiry. Must be in the
      future; validated in service layer.
    - `note`: Max 640 chars. Human-readable description.
    - `metadata`: Arbitrary JSON object, size-limited to 4 KiB UTF-8 to prevent
      storage DoS. Validator serializes to JSON to measure actual byte size.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    expires_in_days: Optional[int] = Field(
        default=None,
        ge=1,
        le=3650,
        description="Relative expiry in days from creation (1-3650)",
    )
    custom_expires_at: Optional[datetime] = Field(
        default=None,
        description="Absolute expiry timestamp (UTC)",
    )
    note: Optional[str] = Field(
        default=None,
        max_length=MAX_NOTE_LENGTH,
        description="Optional human-readable note",
    )
    metadata: Optional[dict[str, Any]] = Field(
        default=None,
        description="Arbitrary key-value metadata (max 4 KiB JSON)",
    )

    @field_validator("metadata", mode="before")
    @classmethod
    def validate_metadata(cls, value: Any) -> Optional[dict[str, Any]]:
        """
        Phase 1: Validate metadata is a dict or None, and size is within limit.

        We serialize to JSON with default=str to handle non-serializable values
        (e.g., datetime) and measure the UTF-8 byte length.
        """
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("metadata must be a JSON object or null")
        # Serialize to measure actual wire size.
        try:
            serialized: bytes = json.dumps(value, default=str, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata contains non-serializable values") from exc
        if len(serialized) > MAX_JSON_BLOB_BYTES:
            raise ValueError(f"metadata exceeds maximum size of {MAX_JSON_BLOB_BYTES} bytes")
        return value

    @field_validator("metadata", mode="after")
    @classmethod
    def clean_metadata(cls, value: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
        """
        Phase 2: Normalize metadata (identity for dicts).

        Could be extended to sort keys, remove null values, etc.
        """
        return value


class LicenseListRequest(BaseModel):
    """
    Query parameters for GET /v1/admin/licenses (paginated listing).

    All fields are optional with sensible defaults. Used by the admin dashboard
    to filter and page through licenses.

    - `status`: Filter by license status string (e.g., "active", "expired").
    - `query`: Free-text search across key, note, metadata (max 64 chars).
    - `page`: 1-indexed page number, minimum 1.
    - `page_size`: Items per page, 1..200 (default 50).
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    status: Optional[str] = Field(
        default=None,
        description="Filter by license status",
    )
    query: Optional[str] = Field(
        default=None,
        max_length=MAX_QUERY_LENGTH,
        description="Free-text search query",
    )
    page: int = Field(
        default=1,
        ge=1,
        description="Page number (1-indexed)",
    )
    page_size: int = Field(
        default=DEFAULT_PAGE_SIZE,
        ge=1,
        le=MAX_PAGE_SIZE,
        description="Items per page",
    )


# =============================================================================
# REQUEST MODELS — KEYAUTH ACTIVATION (STRICTER HWID)
# =============================================================================

class KeyAuthActivateRequest(BaseModel):
    """
    Request body for POST /v1/keyauth/activate.

    KeyAuth is a stricter activation flow used by the native loader.
    The HWID minimum length is 20 characters (vs 1 for standard activation)
    to ensure a real hardware fingerprint is provided, not an empty string.

    Security Notes
    --------------
    - `hwid`: Min 20, max 1024. The loader sends a SHA-256 hex digest (64 chars)
      or similar. The minimum prevents placeholder HWIDs.
    - `client_build`: Same validation as ActivateRequest. Enforced server-side
      so an older loader cannot be used even if the key is valid.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    key: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_KEY_LENGTH,
        description="License key",
    )
    hwid: str = Field(
        default=...,
        min_length=20,
        max_length=MAX_HWID_LENGTH,
        description="Hardware identifier (minimum 20 chars for KeyAuth)",
    )
    client_build: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_BUILD_LENGTH,
        description="Loader build version",
    )

    @field_validator("client_build", mode="before")
    @classmethod
    def validate_client_build(cls, value: Any) -> str:
        """Validate client_build type and non-empty after strip."""
        if not isinstance(value, str):
            raise ValueError("client_build must be a string")
        stripped: str = value.strip()
        if not stripped:
            raise ValueError("client_build must not be empty or whitespace-only")
        if len(stripped) > MAX_BUILD_LENGTH:
            raise ValueError(f"client_build must be at most {MAX_BUILD_LENGTH} characters")
        return stripped

    @field_validator("client_build", mode="after")
    @classmethod
    def clean_client_build(cls, value: str) -> str:
        """Normalize validated client_build (identity)."""
        return value


# =============================================================================
# REQUEST MODELS — AUTHENTICATED CONTEXT (BEARER TOKEN CALLS)
# =============================================================================

class AuthenticatedContextRequest(BaseModel):
    """
    Request body for server-authority calls that carry a bearer token in headers.

    These endpoints (e.g., heartbeat, telemetry) authenticate via the
    Authorization header. The body carries only a nonce and optional build info.

    Security Notes
    --------------
    - `nonce`: Max 64 chars. Single-use server-issued challenge. The server
      stores used nonces with a short TTL (e.g., 5 minutes) to prevent replay.
      If None, the server generates one (for backward compatibility).
    - `client_build`: Optional. If provided, validated against the session's
      recorded build to detect version mismatch.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    nonce: Optional[str] = Field(
        default=None,
        max_length=MAX_NONCE_LENGTH,
        description="Single-use server-issued nonce for replay protection",
    )
    client_build: Optional[str] = Field(
        default=None,
        max_length=MAX_BUILD_LENGTH,
        description="Optional build version for version pinning",
    )


# =============================================================================
# REQUEST MODELS — SECURITY EVENT SUBMISSION
# =============================================================================

class SecurityEventSubmission(BaseModel):
    """
    Request body for POST /v1/security/event.

    The client reports a suspicious signal (integrity failure, debugger detect,
    anomalous timing, etc.). The server NEVER trusts the submitted `level`;
    it is clamped 0..3 here but the enforcement engine derives the real level
    from cumulative server-side history.

    Security Notes
    --------------
    - `level`: Integer 0..3. 0=info, 1=low, 2=medium, 3=high. Client value
      is advisory only.
    - `category`: Max 32 chars. Classification bucket (e.g., "integrity", "debug").
    - `rule`: Max 64 chars. Specific rule that triggered (e.g., "hash_mismatch").
    - `reason`: Max 255 chars. Human-readable description.
    - `evidence`: Arbitrary JSON, max 4 KiB. Contextual data (stack traces,
      memory regions, etc.). Size-limited to prevent storage DoS.
    - All string fields (`category`, `rule`, `reason`) are validated to reject
      control characters (CR, LF, TAB, NUL) to prevent log/DB injection.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    level: int = Field(
        default=1,
        ge=0,
        le=3,
        description="Advisory severity level (0=info, 1=low, 2=medium, 3=high)",
    )
    category: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_CATEGORY_LENGTH,
        description="Event category bucket",
    )
    rule: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_RULE_LENGTH,
        description="Specific rule identifier that triggered",
    )
    reason: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_REASON_LENGTH,
        description="Human-readable reason",
    )
    evidence: Optional[dict[str, Any]] = Field(
        default=None,
        description="Arbitrary contextual evidence (max 4 KiB JSON)",
    )

    @field_validator("category", "rule", "reason", mode="before")
    @classmethod
    def validate_no_control_chars(cls, value: Any) -> str:
        """
        Phase 1: Validate string fields contain no control characters.

        Rejects carriage return, line feed, tab, and null byte to prevent
        injection into structured logs (JSON lines) or database text fields.
        """
        if not isinstance(value, str):
            raise ValueError("must be a string")
        # Check for control characters that break log formatting.
        forbidden_chars: set[str] = {"\r", "\n", "\t", "\x00"}
        if any(ch in value for ch in forbidden_chars):
            raise ValueError("must not contain control characters (CR, LF, TAB, NUL)")
        stripped: str = value.strip()
        if not stripped:
            raise ValueError("must not be empty or whitespace-only")
        return stripped

    @field_validator("category", "rule", "reason", mode="after")
    @classmethod
    def clean_string_field(cls, value: str) -> str:
        """
        Phase 2: Normalize validated string (already stripped).

        Identity function; kept for symmetry and future normalization.
        """
        return value

    @field_validator("evidence", mode="before")
    @classmethod
    def validate_evidence(cls, value: Any) -> Optional[dict[str, Any]]:
        """
        Phase 1: Validate evidence dict size limit (4 KiB JSON).

        Same logic as LicenseCreateRequest.metadata.
        """
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("evidence must be a JSON object or null")
        try:
            serialized: bytes = json.dumps(value, default=str, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("evidence contains non-serializable values") from exc
        if len(serialized) > MAX_JSON_BLOB_BYTES:
            raise ValueError(f"evidence exceeds maximum size of {MAX_JSON_BLOB_BYTES} bytes")
        return value

    @field_validator("evidence", mode="after")
    @classmethod
    def clean_evidence(cls, value: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
        """
        Phase 2: Normalize evidence (identity).

        Could strip null values, sort keys, etc.
        """
        return value


# =============================================================================
# REQUEST MODELS — INTEGRITY MANIFEST
# =============================================================================

class IntegrityFileRecord(BaseModel):
    """
    Single file entry in an integrity manifest.

    The client computes a hash of each protected file and sends the path,
    digest, and optional size. The server verifies against the expected
    manifest for the current build.

    - `path`: Relative path within the game/install directory. Max 512 chars.
    - `digest`: Hex-encoded hash (SHA-256 = 64 chars, but allow up to 128
      for future algorithms). Min 8 chars to catch empty strings.
    - `size`: File size in bytes. Default -1 means "not provided". Used for
      quick length check before hashing.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    path: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_PATH_LENGTH,
        description="Relative file path",
    )
    digest: str = Field(
        default=...,
        min_length=8,
        max_length=MAX_DIGEST_LENGTH,
        description="Hex-encoded file hash",
    )
    size: int = Field(
        default=-1,
        description="File size in bytes; -1 if not provided",
    )


class IntegrityManifestSubmission(BaseModel):
    """
    Request body for POST /v1/integrity/check.

    The client submits a signed manifest of all protected file hashes.
    The `nonce` is issued by GET /v1/integrity/challenge and is single-use,
    so a captured manifest cannot be replayed.

    Security Notes
    --------------
    - `nonce`: Min 8, max 128 chars. Server-generated cryptographic random.
      Verified and marked used atomically.
    - `client_build`: Max 32 chars. Must match the build the manifest was
      generated for.
    - `generated_at`: ISO-8601 timestamp string from the client. Max 40 chars.
      Server checks freshness (e.g., within 5 minutes) to prevent stale replays.
    - `files`: List of IntegrityFileRecord. Max 200 entries to bound processing.
    - `signature`: Ed25519 or similar signature over the canonicalized manifest.
      Min 16, max 128 chars (base64 or hex).
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    nonce: str = Field(
        default=...,
        min_length=8,
        max_length=MAX_CHALLENGE_NONCE_LENGTH,
        description="Single-use server-issued challenge nonce",
    )
    client_build: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_BUILD_LENGTH,
        description="Build version this manifest was generated for",
    )
    generated_at: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_GENERATED_AT_LENGTH,
        description="Client-generated ISO-8601 timestamp",
    )
    files: list[IntegrityFileRecord] = Field(
        default_factory=list,
        max_length=MAX_FILES_IN_MANIFEST,
        description="List of file hash records",
    )
    signature: str = Field(
        default=...,
        min_length=16,
        max_length=MAX_SIGNATURE_LENGTH,
        description="Cryptographic signature of the manifest",
    )


# =============================================================================
# REQUEST MODELS — ADMIN SECURITY EVENT RESOLUTION
# =============================================================================

class SecurityEventResolveRequest(BaseModel):
    """
    Request body for POST /v1/admin/security/events/{event_id}/resolve.

    Admin marks a security event as resolved, dismissed, or escalated.
    The `status` is a free-form string (validated by the service layer against
    allowed values). Optional `note` captures the admin's reasoning.

    - `status`: Max 32 chars. Expected values: "resolved", "dismissed", "escalated".
    - `note`: Max 255 chars. Optional human-readable note.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    status: str = Field(
        default=...,
        min_length=MIN_STRING_LENGTH,
        max_length=MAX_STATUS_LENGTH,
        description="Resolution status (e.g., resolved, dismissed, escalated)",
    )
    note: Optional[str] = Field(
        default=None,
        max_length=MAX_REASON_LENGTH,
        description="Optional admin note",
    )


# =============================================================================
# PUBLIC EXPORTS
# =============================================================================

__all__ = [
    # Response envelopes
    "SuccessResponse",
    "ErrorResponse",
    # Response helpers
    "success",
    "build_success_data",
    "build_success_envelope",
    "return_response",
    # Activation & validation
    "ActivateRequest",
    "ValidateRequest",
    # Admin auth
    "AdminLoginRequest",
    # Admin license management
    "LicenseCreateRequest",
    "LicenseListRequest",
    # KeyAuth (stricter)
    "KeyAuthActivateRequest",
    # Authenticated context
    "AuthenticatedContextRequest",
    # Security events
    "SecurityEventSubmission",
    "SecurityEventResolveRequest",
    # Integrity
    "IntegrityFileRecord",
    "IntegrityManifestSubmission",
]
