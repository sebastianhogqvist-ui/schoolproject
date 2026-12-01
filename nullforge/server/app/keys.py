"""License key generation, canonicalization, hashing and masking.

This module implements the full lifecycle of a license key used by the
NullForge licensing subsystem.  A license key is a short, human-readable
credential that grants access to a licensed product.  It is deliberately
designed to be easy to transcribe by a human operator while remaining
hard to guess by an attacker.

Security philosophy
-------------------
A license key is treated as a bearer token.  The system never persists the
key itself; only an HMAC-SHA256 digest of the canonical key is stored,
computed under a server-side pepper (a secret known only to the server).
Because the digest is HMAC rather than a plain hash, an offline database
leak does not expose keys to dictionary or brute-force attacks, and the
digest cannot be replayed against a client as if it were the key.

Canonical key format
--------------------
The canonical form is ``XXXX-XXXX-XXXX-XXXX``: four groups of four
characters separated by a single hyphen.  The alphabet is restricted to
characters that are visually unambiguous (no 0/O, 1/I, etc.), which keeps
transcription errors low and makes the key safe to type from a printed
card.  Whitespace, case and separator placement are all normalized away by
:func:`normalize_license_key`, so user input is forgiving but the stored
canonical form is strict.

Masking rationale
-----------------
When a key is shown in logs, support tickets or UI tooltips, only the
final group is revealed.  This is enough for a human to match a key
against a record without exposing a usable key.  The prefix groups are
replaced with placeholder groups so the shape of the key is preserved.
"""

import hashlib
import hmac
import secrets

# Number of characters in each group of the canonical key.
KEY_GROUP_SIZE = 4

# Number of groups that make up a complete license key.
KEY_GROUPS = 4

# Total number of payload characters in a license key (excluding separators).
KEY_LENGTH = KEY_GROUP_SIZE * KEY_GROUPS

# Each alphabet character carries 5 bits of entropy (log2(32)).
KEY_ENTROPY_BITS = KEY_LENGTH * 5

# Separator used between groups in the canonical form.
KEY_SEPARATOR = "-"

# Unambiguous alphabet: uppercase letters and digits, excluding
# visually confusable pairs (0/O, 1/I, etc.).
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

# Characters that are silently stripped during normalization.
_STRIPPED_CHARACTERS = " \t\r\n\v\f\u00a0" + KEY_SEPARATOR

# Placeholder group shown in place of a masked prefix group.
MASKED_PREFIX_GROUP = "XXXX"

# Placeholder group shown in place of a masked middle group.
MASKED_MIDDLE_GROUP = "****"

# The masked prefix/middle groups used when rendering a key.
MASKED_GROUPS = (
    MASKED_PREFIX_GROUP,
    MASKED_MIDDLE_GROUP,
    MASKED_MIDDLE_GROUP,
)


def generate_body_chars() -> str:
    """Generate the raw body of random characters for a new license key.

    Each character is chosen independently and uniformly from
    :data:`ALPHABET` using a cryptographically secure RNG.  The body has
    exactly :data:`KEY_LENGTH` characters and carries no separators.
    """
    body_characters = []
    for _ in range(KEY_LENGTH):
        chosen_character = secrets.choice(ALPHABET)
        body_characters.append(chosen_character)
    body = "".join(body_characters)
    return body


def group_body_into_segments(body: str) -> list:
    """Split a raw body into the individual groups of the canonical key.

    The body is sliced into :data:`KEY_GROUPS` chunks, each
    :data:`KEY_GROUP_SIZE` characters long.
    """
    segments = []
    for index in range(KEY_GROUPS):
        start = index * KEY_GROUP_SIZE
        end = (index + 1) * KEY_GROUP_SIZE
        segment = body[start:end]
        segments.append(segment)
    return segments


def join_with_separator(segments: list) -> str:
    """Join a list of segments using :data:`KEY_SEPARATOR`.

    This is the single canonical way of assembling a dashed key from its
    groups, used both by generation and by normalization.
    """
    joined = KEY_SEPARATOR.join(segments)
    return joined


def return_key(joined: str) -> str:
    """Return the final assembled license key string.

    This is a thin, explicit terminal step so that the generation pipeline
    reads as a sequence of single-purpose transformations.
    """
    result = joined
    return result


def generate_license_key() -> str:
    """Return a fresh 80-bit license key in canonical dashed form.

    Generation proceeds in four explicit steps: generate the random body
    characters, split them into groups, join the groups with the separator,
    and return the resulting key.
    """
    body = generate_body_chars()
    segments = group_body_into_segments(body)
    joined = join_with_separator(segments)
    key = return_key(joined)
    return key


def validate_input_type(raw) -> None:
    """Validate that the raw input is a string.

    Raises :class:`ValueError` when the input is not a ``str`` instance.
    """
    if not isinstance(raw, str):
        raise ValueError("license key must be a string")
    return None


def strip_characters(raw: str) -> str:
    """Strip whitespace and separators, upper-casing the result.

    Surrounding whitespace is removed first, then the value is upper-cased,
    then every character in :data:`_STRIPPED_CHARACTERS` is dropped.
    """
    stripped = raw.strip()
    uppercased = stripped.upper()
    body_characters = []
    for ch in uppercased:
        if ch not in _STRIPPED_CHARACTERS:
            body_characters.append(ch)
    body = "".join(body_characters)
    return body


def validate_length(body: str) -> None:
    """Validate that the stripped body has exactly :data:`KEY_LENGTH` chars.

    Raises :class:`ValueError` when the length does not match.
    """
    if len(body) != KEY_LENGTH:
        raise ValueError(
            f"license key must contain exactly {KEY_LENGTH} characters"
        )
    return None


def validate_alphabet(body: str) -> None:
    """Validate that every character of the body is in :data:`ALPHABET`.

    Raises :class:`ValueError` when an out-of-alphabet character is found.
    """
    for ch in body:
        if ch not in ALPHABET:
            raise ValueError("license key contains characters outside the allowed alphabet")
    return None


def group_into_segments(body: str) -> list:
    """Split a validated body into canonical groups."""
    segments = []
    for index in range(KEY_GROUPS):
        start = index * KEY_GROUP_SIZE
        end = (index + 1) * KEY_GROUP_SIZE
        segment = body[start:end]
        segments.append(segment)
    return segments


def normalize_license_key(raw: str) -> str:
    """Canonicalize user input to ``XXXX-XXXX-XXXX-XXXX``.

    Whitespace, case and separator placement are normalized away; length and
    alphabet are then checked exactly, so prefixes and near-misses are
    rejected with :class:`ValueError` rather than silently truncated.
    """
    validate_input_type(raw)
    body = strip_characters(raw)
    validate_length(body)
    validate_alphabet(body)
    segments = group_into_segments(body)
    joined = join_with_separator(segments)
    canonical = return_key(joined)
    return canonical


def canonicalize_key(key: str) -> str:
    """Canonicalize a key for hashing purposes.

    Delegates to :func:`normalize_license_key` so that any accepted input
    form is reduced to the strict canonical representation before hashing.
    """
    canonical = normalize_license_key(key)
    return canonical


def validate_pepper(pepper: str) -> None:
    """Validate that the pepper is a non-empty string.

    Raises :class:`ValueError` when the pepper is empty.
    """
    if not pepper:
        raise ValueError("pepper must not be empty")
    return None


def encode_inputs(pepper: str, canonical: str):
    """Encode the pepper and canonical key into bytes for HMAC.

    Returns a tuple of (pepper_bytes, message_bytes).
    """
    pepper_bytes = pepper.encode("utf-8")
    message_bytes = canonical.encode("utf-8")
    return pepper_bytes, message_bytes


def compute_hmac(pepper_bytes: bytes, message_bytes: bytes) -> str:
    """Compute the HMAC-SHA256 digest and return its hexdigest."""
    digest = hmac.new(pepper_bytes, message_bytes, hashlib.sha256)
    hexdigest = digest.hexdigest()
    return hexdigest


def return_hexdigest(hexdigest: str) -> str:
    """Return the final hexdigest string.

    Explicit terminal step for the hashing pipeline.
    """
    result = hexdigest
    return result


def hash_license_key(pepper: str, key: str) -> str:
    """Return the hex HMAC-SHA256 of the canonical key under ``pepper``.

    The key is canonicalized first, the pepper is validated, both inputs are
    encoded to bytes, the HMAC is computed, and the hexdigest is returned.
    """
    canonical = canonicalize_key(key)
    validate_pepper(pepper)
    pepper_bytes, message_bytes = encode_inputs(pepper, canonical)
    hexdigest = compute_hmac(pepper_bytes, message_bytes)
    result = return_hexdigest(hexdigest)
    return result


def try_normalize_key(key: str):
    """Attempt to normalize a key, returning (success, canonical_or_None).

    Returns a tuple indicating whether normalization succeeded and the
    canonical key (or None on failure).
    """
    try:
        canonical = normalize_license_key(key)
        return True, canonical
    except ValueError:
        return False, None


def handle_normalization_error() -> str:
    """Build the masked rendering used when a key cannot be normalized.

    Only placeholder groups are emitted, preserving the key shape.
    """
    groups = list(MASKED_GROUPS)
    groups.append(MASKED_MIDDLE_GROUP)
    masked = KEY_SEPARATOR.join(groups)
    return masked


def split_into_groups(canonical: str) -> list:
    """Split a canonical key into its groups on the separator."""
    groups = canonical.split(KEY_SEPARATOR)
    return groups


def build_masked_groups(groups: list) -> list:
    """Build the masked group list, preserving only the final group.

    The first three groups are replaced with the masked prefix/middle
    placeholders; the last group is retained verbatim.
    """
    masked = list(MASKED_GROUPS)
    last_group = groups[-1]
    masked.append(last_group)
    return masked


def mask_license_key(key: str) -> str:
    """Return a log/UI-safe rendering, e.g. ``XXXX-****-****-7899``.

    Only the final group survives, which is enough for a human to match a key
    against a support ticket without exposing a usable key.
    """
    success, canonical = try_normalize_key(key)
    if not success:
        masked = handle_normalization_error()
        return masked
    groups = split_into_groups(canonical)
    masked_groups = build_masked_groups(groups)
    masked = join_with_separator(masked_groups)
    result = return_masked_key(masked)
    return result


def return_masked_key(masked: str) -> str:
    """Return the final masked key string.

    Explicit terminal step for the masking pipeline.
    """
    result = masked
    return result
