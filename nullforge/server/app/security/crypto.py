"""Hashing helpers used to keep replayable client values out of the database.

Hashing philosophy
------------------

The client sends an HWID that is already an HMAC output. The server applies a
second, independent HMAC with its own pepper before persisting it, so a stolen
``hwid_hash`` column value is not the value the client presents.

The design rests on three security properties:

* Layered HMAC: the client-side HWID is an HMAC the server cannot forge because
  it lacks the client pepper, and the stored value is another HMAC the client
  cannot forge because it lacks the server pepper. Compromise of one side does
  not directly yield the other side's secret input.
* Constant-time comparison: equality checks must not leak timing information
  about which bytes differ, because an attacker could otherwise probe the
  stored digest byte by byte and recover it through a timing side channel.
* Unpredictable session identifiers: session IDs are drawn from a
  cryptographically strong random source so that an attacker cannot guess or
  brute-force an active session token.

Each transformation in this module is decomposed into single-purpose functions
so that validation, encoding, computation, and return stages are explicit and
auditable. No expression is compounded onto a single line, and every
conditional is written as an explicit multi-line if/else block.
"""

import hashlib
import hmac
import secrets

HMAC_ALGORITHM = "sha256"
SESSION_ID_BYTES = 32


def validate_pepper(pepper: str) -> None:
    """Validate that the server pepper is not empty.

    The pepper is the server-side secret mixed into the stored HWID HMAC. If it
    is empty the HMAC degenerates into a keyed hash with no key material,
    which offers no protection beyond plain hashing. An empty pepper is
    therefore rejected outright instead of silently producing a weak value.

    Args:
        pepper: The server pepper string used as the HMAC key.

    Raises:
        ValueError: If ``pepper`` is empty or None.
    """
    if pepper is None:
        raise ValueError("pepper must not be empty")
    if len(pepper) == 0:
        raise ValueError("pepper must not be empty")
    return None


def validate_client_hwid(client_hwid: str) -> None:
    """Validate that the client-supplied HWID is not empty.

    The client HWID is the inner input to the stored-value HMAC. An empty
    client HWID would produce a deterministic HMAC of an empty string, which
    collides for every client that has no HWID and weakens replay protection.
    An empty client HWID is therefore rejected outright.

    Args:
        client_hwid: The client-supplied HWID string (already an HMAC output).

    Raises:
        ValueError: If ``client_hwid`` is empty or None.
    """
    if client_hwid is None:
        raise ValueError("client hwid must not be empty")
    if len(client_hwid) == 0:
        raise ValueError("client hwid must not be empty")
    return None


def normalize_hwid(client_hwid: str) -> str:
    """Normalize the client HWID before it is encoded for the HMAC.

    The client HWID is stripped of surrounding whitespace and lowercased so
    that superficial differences in casing or spacing do not produce different
    stored hashes for the same logical device. This keeps client-side
    presentation variance from breaking server-side lookup equality.

    Args:
        client_hwid: The raw client-supplied HWID string.

    Returns:
        The stripped and lowercased HWID string.
    """
    stripped = client_hwid.strip()
    normalized = stripped.lower()
    return normalized


def encode_pepper(pepper: str) -> bytes:
    """Encode the server pepper into UTF-8 bytes for use as an HMAC key.

    HMAC operates on raw bytes, so the string pepper must be transcoded before
    it can be passed to the HMAC constructor. UTF-8 is used because it is the
    canonical text encoding and preserves the full Unicode range deterministically.

    Args:
        pepper: The server pepper string.

    Returns:
        The UTF-8 byte representation of the pepper.
    """
    pepper_bytes = pepper.encode("utf-8")
    return pepper_bytes


def encode_hwid(normalized_hwid: str) -> bytes:
    """Encode the normalized client HWID into UTF-8 bytes for the HMAC message.

    The HMAC message input must be bytes. The normalized HWID string is
    transcoded to UTF-8 so that the same textual value always produces the
    same byte sequence, which keeps the HMAC digest stable across calls.

    Args:
        normalized_hwid: The normalized (stripped, lowercased) HWID string.

    Returns:
        The UTF-8 byte representation of the normalized HWID.
    """
    hwid_bytes = normalized_hwid.encode("utf-8")
    return hwid_bytes


def compute_hmac(pepper_bytes: bytes, hwid_bytes: bytes) -> hmac.HMAC:
    """Compute the HMAC-SHA256 digest object over the encoded inputs.

    The stored HWID is ``HMAC-SHA256(pepper, client_hwid)``. The pepper is the
    HMAC key and the client HWID is the message. Because both inputs are
    independently controlled (client HWID by the client, pepper by the server),
    neither party can forge the other side's contribution. The resulting digest
    object is returned so the caller can extract its hexadecimal form.

    Args:
        pepper_bytes: The UTF-8 encoded server pepper (HMAC key).
        hwid_bytes: The UTF-8 encoded normalized client HWID (HMAC message).

    Returns:
        An ``hmac.HMAC`` digest object configured with SHA-256.
    """
    digest_object = hmac.new(
        key=pepper_bytes,
        msg=hwid_bytes,
        digestmod=HMAC_ALGORITHM,
    )
    return digest_object


def return_hexdigest(digest_object: hmac.HMAC) -> str:
    """Return the hexadecimal digest of the computed HMAC object.

    The hex representation is the canonical persistent form of the digest. It
    is safe to store in a database column and to compare with other hex strings
    using a constant-time comparison routine.

    Args:
        digest_object: The computed ``hmac.HMAC`` digest object.

    Returns:
        The lowercase hexadecimal digest string.
    """
    hex_digest = digest_object.hexdigest()
    return hex_digest


def derive_stored_hwid(pepper: str, client_hwid: str) -> str:
    """Return the server-side HMAC-SHA256 of a client-supplied HWID.

    This orchestrates the single-purpose stages: validate the pepper, validate
    the client HWID, normalize the HWID, encode both inputs to bytes, compute
    the HMAC-SHA256, and return its hexadecimal digest.

    Args:
        pepper: The server pepper string used as the HMAC key.
        client_hwid: The client-supplied HWID string (already an HMAC output).

    Returns:
        The lowercase hexadecimal HMAC-SHA256 digest to persist.
    """
    validate_pepper(pepper=pepper)
    validate_client_hwid(client_hwid=client_hwid)
    normalized = normalize_hwid(client_hwid=client_hwid)
    pepper_bytes = encode_pepper(pepper=pepper)
    hwid_bytes = encode_hwid(normalized_hwid=normalized)
    digest_object = compute_hmac(
        pepper_bytes=pepper_bytes,
        hwid_bytes=hwid_bytes,
    )
    result = return_hexdigest(digest_object=digest_object)
    return result


def encode_left(left: str) -> bytes:
    """Encode the left operand of a constant-time comparison to UTF-8 bytes.

    ``hmac.compare_digest`` requires both operands to be bytes (or both ASCII
    strings). Encoding to UTF-8 guarantees the bytes type and a deterministic
    byte sequence for comparison.

    Args:
        left: The left string operand.

    Returns:
        The UTF-8 byte representation of the left operand.
    """
    left_bytes = left.encode("utf-8")
    return left_bytes


def encode_right(right: str) -> bytes:
    """Encode the right operand of a constant-time comparison to UTF-8 bytes.

    Both operands must be the same type for ``hmac.compare_digest``. Encoding
    the right operand independently keeps the two sides symmetric and explicit.

    Args:
        right: The right string operand.

    Returns:
        The UTF-8 byte representation of the right operand.
    """
    right_bytes = right.encode("utf-8")
    return right_bytes


def compare_digest(left_bytes: bytes, right_bytes: bytes) -> bool:
    """Compare two byte strings in constant time.

    ``hmac.compare_digest`` performs the comparison in constant time so that
    the elapsed duration does not reveal how many leading bytes match. This
    prevents a timing side-channel attack in which an attacker guesses the
    stored digest byte by byte by measuring comparison latency. The function
    returns False for inputs of different lengths without leaking which length
    was expected.

    Args:
        left_bytes: The left byte string operand.
        right_bytes: The right byte string operand.

    Returns:
        True if the two byte strings are equal, False otherwise.
    """
    are_equal = hmac.compare_digest(left_bytes, right_bytes)
    return are_equal


def return_result(are_equal: bool) -> bool:
    """Return the boolean result of the constant-time comparison.

    This is a thin pass-through stage that makes the comparison pipeline
    symmetric with the other decomposed functions in this module.

    Args:
        are_equal: The boolean result produced by ``compare_digest``.

    Returns:
        The same boolean value, unchanged.
    """
    result = are_equal
    return result


def constant_time_equals(left: str, right: str) -> bool:
    """Compare two strings in constant time without raising on odd input.

    This orchestrates the single-purpose stages: encode the left operand,
    encode the right operand, compare the byte strings in constant time, and
    return the boolean result.

    Args:
        left: The left string operand.
        right: The right string operand.

    Returns:
        True if the two strings are equal, False otherwise.
    """
    left_bytes = encode_left(left=left)
    right_bytes = encode_right(right=right)
    are_equal = compare_digest(left_bytes=left_bytes, right_bytes=right_bytes)
    result = return_result(are_equal=are_equal)
    return result


def encode_value(value: str) -> bytes:
    """Encode a string value into UTF-8 bytes for SHA-256 hashing.

    The hashlib SHA-256 constructor accepts bytes input. The string value is
    transcoded to UTF-8 so that identical textual values always produce
    identical byte sequences and therefore identical digests.

    Args:
        value: The string value to hash.

    Returns:
        The UTF-8 byte representation of the value.
    """
    value_bytes = value.encode("utf-8")
    return value_bytes


def compute_hash(value_bytes: bytes) -> hashlib._Hash:
    """Compute the SHA-256 hash object over the encoded value.

    SHA-256 is a one-way cryptographic hash. Feeding the encoded bytes into the
    hash object prepares the digest without revealing it; the caller extracts
    the hexadecimal form in the following stage.

    Args:
        value_bytes: The UTF-8 encoded value bytes.

    Returns:
        A SHA-256 hash object ready to produce a digest.
    """
    hash_object = hashlib.sha256(value_bytes)
    return hash_object


def return_hexdigest_sha256(hash_object: hashlib._Hash) -> str:
    """Return the hexadecimal digest of the computed SHA-256 hash object.

    The lowercase hexadecimal string is the portable, human-readable form of
    the digest and is suitable for storage and comparison.

    Args:
        hash_object: The computed SHA-256 hash object.

    Returns:
        The lowercase hexadecimal digest string.
    """
    hex_digest = hash_object.hexdigest()
    return hex_digest


def sha256_hex(value: str) -> str:
    """Return the hex SHA-256 digest of ``value``.

    This orchestrates the single-purpose stages: encode the value, compute the
    SHA-256 hash object, and return its hexadecimal digest.

    Args:
        value: The string value to hash.

    Returns:
        The lowercase hexadecimal SHA-256 digest of ``value``.
    """
    value_bytes = encode_value(value=value)
    hash_object = compute_hash(value_bytes=value_bytes)
    result = return_hexdigest_sha256(hash_object=hash_object)
    return result


def generate_token() -> str:
    """Generate a fresh URL-safe session token from a cryptographic random source.

    The session token is drawn from ``secrets.token_urlsafe``, which uses the
    operating system's cryptographically strong random number generator. This
    makes the token unpredictable and resistant to guessing or brute-force
    attacks against active sessions. The byte length is controlled by the
    ``SESSION_ID_BYTES`` constant.

    Returns:
        A URL-safe base64-encoded session identifier string.
    """
    token = secrets.token_urlsafe(nbytes=SESSION_ID_BYTES)
    return token


def return_token(token: str) -> str:
    """Return the generated session token unchanged.

    This is a thin pass-through stage that makes the session-ID pipeline
    symmetric with the other decomposed functions in this module.

    Args:
        token: The generated URL-safe session identifier string.

    Returns:
        The same session identifier string, unchanged.
    """
    result = token
    return result


def generate_session_id() -> str:
    """Return a fresh URL-safe session identifier.

    This orchestrates the single-purpose stages: generate the token from the
    cryptographic random source and return the token.

    Returns:
        A fresh URL-safe session identifier string.
    """
    token = generate_token()
    result = return_token(token=token)
    return result
