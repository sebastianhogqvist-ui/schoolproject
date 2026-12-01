"""Client-side file integrity verification utilities.

This module implements the server-side half of a client attestation
protocol.  The design goal is to let a server decide, with cryptographic
confidence, whether the binary and modules a client claims to be running
are the ones the server expects.

High level design
-----------------

1. The client walks a list of interesting paths (its own executable,
   loaded shared objects, injected libraries, and so on).  For each path
   it records a :class:`FileHash` consisting of the path, the hashing
   algorithm, the hex digest, the byte size, and the modification time.

2. All of those records are collected into an :class:`IntegrityManifest`.
   The manifest also carries a ``version``, a ``client_build`` tag, a
   ``generated_at`` timestamp, and a single-use ``nonce``.

3. The client serialises a *deterministic* subset of the manifest into a
   signing payload (see :func:`manifest_signing_payload`) and signs it
   with an HMAC-SHA256 under a shared secret ("pepper").  The signature
   is stored back on the manifest.

4. The server receives the raw manifest string, parses it with strict
   validation (:func:`parse_submitted_manifest`), recomputes the signing
   payload, and verifies the signature in constant time
   (:func:`verify_manifest_signature`).

5. Finally the server compares the manifest against its own expectations
   via :func:`verify_against_expected`, producing an
   :class:`IntegrityVerdict`.

Why the signing payload is deterministic
----------------------------------------

Both sides must be able to recompute the exact same byte string from the
manifest.  To achieve that we:

* Use ``json.dumps(..., sort_keys=True)`` so dictionary ordering never
  affects the output.
* Exclude the ``signature`` field itself (it cannot be covered by the
  signature it produces).
* Include only the fields that prove *which* files were running:
  ``client_build``, ``generated_at``, ``nonce``, ``version`` and, for
  each file, ``path`` / ``digest`` / ``size``.

Why constant-time comparison matters
------------------------------------

Signature verification uses :func:`hmac.compare_digest` rather than the
``==`` operator.  A naive equality check short-circuits on the first
differing byte, which leaks timing information about how many leading
bytes of a forged signature are correct.  An attacker who can submit
many manifests and measure response latency could, in principle, forge a
valid signature byte by byte.  Constant-time comparison removes that
side channel.

Resource-exhaustion guards
--------------------------

Because manifests arrive from untrusted clients, several limits are
enforced:

* ``MAX_FILE_BYTES`` caps the size of any single file that will be
  hashed (defence in depth against memory exhaustion while reading).
* ``MAX_MANIFEST_TOTAL_BYTES`` caps both the raw JSON size and the sum
  of declared per-file sizes.
* ``MAX_MANIFEST_ENTRIES`` caps the number of file records.
* ``MIN_MANIFEST_NONCE_LENGTH`` ensures the nonce carries enough entropy
  to be a credible single-use value.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

# ---------------------------------------------------------------------------
# Module level constants
# ---------------------------------------------------------------------------

# The default hashing algorithm used everywhere in this module.
HASH_ALGORITHM = "sha256"

# The number of hex characters in a SHA-256 digest (32 bytes -> 64 hex).
HASH_HEX_LENGTH = 64

# Maximum number of bytes that will be read from a single file.
# 64 MiB guard against pathological inputs.
MAX_FILE_BYTES = 64 * 1024 * 1024

# Maximum total size (raw JSON or sum of declared sizes) of a manifest.
# 128 MiB total manifest size limit.
MAX_MANIFEST_TOTAL_BYTES = 128 * 1024 * 1024

# The manifest schema version understood by this module.
MANIFEST_VERSION = 1

# Maximum number of file entries allowed in a single manifest.
MAX_MANIFEST_ENTRIES = 200

# Minimum length (in characters) of the manifest nonce.
MIN_MANIFEST_NONCE_LENGTH = 8

# The set of characters considered valid in a hex digest.
# Stored as a frozenset for O(1) membership tests.
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class FileHash:
    """One file's integrity record.

    Attributes
    ----------
    path:
        The filesystem path the record describes.
    algorithm:
        The name of the hashing algorithm used (e.g. ``"sha256"``).
    digest:
        The lowercase-or-uppercase hex digest of the file contents.
    size:
        The size of the file in bytes.  ``-1`` is used as a sentinel for
        "missing but recorded" entries produced by
        :func:`build_manifest` when ``include_missing`` is true.
    mtime:
        The file modification time as a POSIX timestamp (seconds since
        the epoch).  ``0.0`` is used as a sentinel for missing files.
    """

    path: str
    algorithm: str
    digest: str
    size: int
    mtime: float

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-serialisable view of this record.

        The dataclass is converted to a plain ``dict`` via
        :func:`dataclasses.asdict`, which recursively copies any nested
        dataclasses (there are none here, but the helper stays correct if
        the record ever grows one).
        """
        return asdict(self)


@dataclass(slots=True)
class IntegrityManifest:
    """A signed set of file hashes that the client proves it controls.

    Attributes
    ----------
    version:
        The manifest schema version.  Defaults to
        :data:`MANIFEST_VERSION`.
    client_build:
        An opaque build identifier supplied by the client.
    generated_at:
        ISO-8601 timestamp describing when the manifest was produced.
    nonce:
        A single-use random value that prevents replay attacks.
    files:
        The list of :class:`FileHash` records covered by the manifest.
    signature:
        The hex HMAC-SHA256 over the signing payload.  Empty until the
        manifest is signed.
    """

    version: int = MANIFEST_VERSION
    client_build: str = ""
    generated_at: str = ""
    nonce: str = ""
    files: list[FileHash] = field(default_factory=list)
    signature: str = ""


# ---------------------------------------------------------------------------
# Low level hashing helpers
# ---------------------------------------------------------------------------


def hash_bytes(data: bytes | str, *, algorithm: str = HASH_ALGORITHM) -> str:
    """Return the hex digest of ``data`` using ``algorithm``.

    Accepts either bytes or str.  When ``data`` is a ``str`` it is first
    encoded as UTF-8 so that the digest is stable across platforms.

    Parameters
    ----------
    data:
        The payload to hash.
    algorithm:
        The name of a hash algorithm understood by :func:`hashlib.new`.

    Returns
    -------
    str
        The lowercase hexadecimal digest.
    """
    # Encode str inputs to UTF-8 bytes; pass bytes through unchanged.
    if isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = data

    # Construct a fresh hasher for the requested algorithm.
    hasher = hashlib.new(algorithm)

    # Feed the raw bytes into the hasher.
    hasher.update(raw)

    # Return the hex digest.
    return hasher.hexdigest()


# ---------------------------------------------------------------------------
# File hashing (split into single-purpose helpers)
# ---------------------------------------------------------------------------


def initialize_hasher(algorithm: str) -> Any:
    """Create and return a fresh hasher for ``algorithm``.

    This is the first step of :func:`hash_file`.  Keeping it separate
    makes the hashing pipeline easy to test in isolation.
    """
    hasher = hashlib.new(algorithm)
    return hasher


def read_file_in_chunks(
    path: str, hasher: Any, max_bytes: int
) -> int:
    """Read ``path`` in 64 KiB chunks, updating ``hasher`` as we go.

    Returns the total number of bytes read.  Raises :class:`ValueError`
    if the accumulated size exceeds ``max_bytes`` so that a malicious or
    corrupted file cannot exhaust memory.

    The file is opened in binary mode and closed automatically by the
    context manager.
    """
    # Track the running total of bytes read so far.
    size = 0

    # Open the file in binary mode for reading.
    with open(path, "rb") as handle:
        # Repeatedly read 64 KiB chunks until EOF (empty bytes).
        for chunk in iter(lambda: handle.read(65536), b""):
            # Accumulate the size of this chunk.
            size += len(chunk)

            # Enforce the per-file size limit as we go.
            check_size_limit(path, size, max_bytes)

            # Feed the chunk into the hasher.
            hasher.update(chunk)

    # Return the total size read.
    return size


def check_size_limit(path: str, size: int, max_bytes: int) -> None:
    """Raise :class:`ValueError` if ``size`` exceeds ``max_bytes``.

    This is a standalone guard so the limit check can be unit tested
    without touching the filesystem.
    """
    if size > max_bytes:
        raise ValueError(f"file at {path} exceeds {max_bytes} bytes")


def get_mtime(path: str) -> float:
    """Return the modification time of ``path`` as a POSIX timestamp."""
    mtime = os.path.getmtime(path)
    return mtime


def construct_file_hash(
    path: str,
    algorithm: str,
    digest: str,
    size: int,
    mtime: float,
) -> FileHash:
    """Assemble a :class:`FileHash` from its component parts."""
    record = FileHash(
        path=path,
        algorithm=algorithm,
        digest=digest,
        size=size,
        mtime=mtime,
    )
    return record


def return_file_hash(record: FileHash) -> FileHash:
    """Return the constructed :class:`FileHash` unchanged.

    This trivial indirection exists so :func:`hash_file` reads as a
    sequence of named steps.
    """
    return record


def hash_file(
    path: str, *, algorithm: str = HASH_ALGORITHM, max_bytes: int = MAX_FILE_BYTES
) -> FileHash:
    """Read ``path`` in chunks and return its :class:`FileHash`.

    Raises :class:`FileNotFoundError` if the file does not exist, and
    :class:`ValueError` if it exceeds ``max_bytes`` (defence in depth
    against memory exhaustion).

    The implementation is deliberately decomposed into single-purpose
    helpers so each step can be reasoned about and tested independently.
    """
    # Step 1: create a fresh hasher for the requested algorithm.
    hasher = initialize_hasher(algorithm)

    # Step 2: stream the file through the hasher, enforcing size limits.
    size = read_file_in_chunks(path, hasher, max_bytes)

    # Step 3: capture the modification time for the record.
    mtime = get_mtime(path)

    # Step 4: compute the final hex digest from the hasher.
    digest = hasher.hexdigest()

    # Step 5: assemble the record from its parts.
    record = construct_file_hash(
        path=path,
        algorithm=algorithm,
        digest=digest,
        size=size,
        mtime=mtime,
    )

    # Step 6: hand the record back to the caller.
    return return_file_hash(record)


# ---------------------------------------------------------------------------
# Manifest construction (split into single-purpose helpers)
# ---------------------------------------------------------------------------


def iterate_paths(paths: list[str]) -> Iterator[str]:
    """Yield each path from ``paths`` one at a time.

    Wrapping the iteration in a generator keeps :func:`build_manifest`
    focused on the per-path decision logic.
    """
    for path in paths:
        yield path


def try_hash_each_file(
    path: str,
    algorithm: str,
    files: list[FileHash],
    include_missing: bool,
) -> None:
    """Attempt to hash ``path`` and append the result to ``files``.

    Missing files are either recorded with a sentinel record (when
    ``include_missing`` is true) or silently skipped.  Any other
    :class:`OSError` or :class:`ValueError` causes the path to be
    skipped.
    """
    try:
        # Attempt to hash the file normally.
        record = hash_file(path, algorithm=algorithm)
        files.append(record)
    except FileNotFoundError:
        # The file does not exist: maybe record a sentinel.
        handle_file_not_found(path, algorithm, files, include_missing)
    except (OSError, ValueError):
        # Any other OS-level or validation error: skip the path.
        handle_os_error()


def handle_file_not_found(
    path: str,
    algorithm: str,
    files: list[FileHash],
    include_missing: bool,
) -> None:
    """Record a sentinel entry for a missing file when requested."""
    if include_missing:
        sentinel = FileHash(
            path=path,
            algorithm=algorithm,
            digest="",
            size=-1,
            mtime=0.0,
        )
        files.append(sentinel)


def handle_os_error() -> None:
    """Handle a non-``FileNotFoundError`` OS/ValueError by doing nothing.

    The path is simply omitted from the manifest.
    """
    return None


def construct_manifest(
    client_build: str,
    files: list[FileHash],
) -> IntegrityManifest:
    """Assemble an :class:`IntegrityManifest` from the collected files."""
    manifest = IntegrityManifest(
        version=MANIFEST_VERSION,
        client_build=client_build,
        generated_at=datetime.now(UTC).isoformat(),
        files=files,
    )
    return manifest


def return_manifest(manifest: IntegrityManifest) -> IntegrityManifest:
    """Return the constructed manifest unchanged."""
    return manifest


def build_manifest(
    paths: list[str],
    *,
    client_build: str = "",
    include_missing: bool = False,
    algorithm: str = HASH_ALGORITHM,
) -> IntegrityManifest:
    """Build an :class:`IntegrityManifest` covering every path in ``paths``.

    For each path we try to hash it.  Missing files are handled according
    to ``include_missing``.  Other errors cause the path to be skipped.
    """
    # Accumulate the per-file records here.
    files: list[FileHash] = []

    # Walk every requested path.
    for path in iterate_paths(paths):
        # Try to hash this path, handling failures per policy.
        try_hash_each_file(path, algorithm, files, include_missing)

    # Assemble the manifest from the collected records.
    manifest = construct_manifest(client_build, files)

    # Hand the manifest back to the caller.
    return return_manifest(manifest)


# ---------------------------------------------------------------------------
# Signing payload / signing / verification
# ---------------------------------------------------------------------------


def manifest_signing_payload(manifest: IntegrityManifest) -> str:
    """Return the deterministic JSON string covered by the signature.

    Everything that proves *which* files the client was running is
    covered: the client build, the generation timestamp, the single-use
    nonce, the manifest version and each file's path/digest/size.  The
    signature itself is excluded so either side can recompute it over the
    same payload.

    Determinism is guaranteed by ``sort_keys=True`` and by only emitting
    primitive values (strings and ints) in a fixed shape.
    """
    # Build the per-file list of dicts that will be signed.
    signed_files: list[dict[str, Any]] = []
    for record in manifest.files:
        entry: dict[str, Any] = {
            "path": record.path,
            "digest": record.digest,
            "size": record.size,
        }
        signed_files.append(entry)

    # Assemble the top-level payload dictionary.
    payload: dict[str, Any] = {
        "client_build": manifest.client_build,
        "files": signed_files,
        "generated_at": manifest.generated_at,
        "nonce": manifest.nonce,
        "version": manifest.version,
    }

    # Serialise with sorted keys so both sides agree byte-for-byte.
    serialised = json.dumps(payload, sort_keys=True)

    # Return the deterministic string.
    return serialised


def sign_manifest(manifest: IntegrityManifest, pepper: str) -> str:
    """Return the hex HMAC-SHA256 of the signing payload under ``pepper``.

    Raises :class:`ValueError` if ``pepper`` is empty, because an empty
    secret would make every signature trivially forgeable.
    """
    # Reject an empty pepper outright.
    if not pepper:
        raise ValueError("pepper must not be empty")

    # Encode the pepper as UTF-8 bytes for HMAC.
    pepper_bytes = pepper.encode("utf-8")

    # Compute the deterministic signing payload and encode it.
    payload = manifest_signing_payload(manifest)
    payload_bytes = payload.encode("utf-8")

    # Compute the HMAC-SHA256 digest.
    digest = hmac.new(
        pepper_bytes,
        payload_bytes,
        HASH_ALGORITHM,
    ).hexdigest()

    # Return the hex signature.
    return digest


def validate_pepper(pepper: str) -> bool:
    """Return whether ``pepper`` is non-empty.

    An empty pepper must always cause verification to fail: a deployment
    without the signing secret must never treat a manifest as authentic.
    """
    if not pepper:
        return False
    return True


def compute_expected_signature(
    manifest: IntegrityManifest, pepper: str
) -> str:
    """Recompute the expected signature for ``manifest`` under ``pepper``."""
    expected = sign_manifest(manifest, pepper)
    return expected


def compare_constant_time(expected: str, actual: str) -> bool:
    """Compare two signatures in constant time.

    Uses :func:`hmac.compare_digest` to avoid leaking timing information
    about how many leading bytes matched.  Both inputs are encoded as
    UTF-8 bytes before comparison.
    """
    expected_bytes = expected.encode("utf-8")
    actual_bytes = actual.encode("utf-8")
    result = hmac.compare_digest(expected_bytes, actual_bytes)
    return result


def return_result(result: bool) -> bool:
    """Return the boolean verification result unchanged."""
    return result


def verify_manifest_signature(manifest: IntegrityManifest, pepper: str) -> bool:
    """Return whether ``manifest.signature`` verifies under ``pepper``.

    The comparison is constant-time.  An empty pepper always fails: a
    deployment without the signing secret must never treat a manifest as
    authentic.
    """
    # Step 1: reject an empty pepper immediately.
    if not validate_pepper(pepper):
        return return_result(False)

    # Step 2: recompute the signature the client should have produced.
    expected = compute_expected_signature(manifest, pepper)

    # Step 3: compare in constant time against the supplied signature.
    result = compare_constant_time(expected, manifest.signature)

    # Step 4: return the boolean outcome.
    return return_result(result)


# ---------------------------------------------------------------------------
# Parsing / validation of client-submitted manifests
# ---------------------------------------------------------------------------


class ManifestParseError(ValueError):
    """Raised when a client-submitted manifest fails strict validation."""


def _is_hex_digest(digest: str) -> bool:
    """Return whether ``digest`` is a hex string of exactly ``HASH_HEX_LENGTH``.

    Both lowercase and uppercase hex digits are accepted, matching the
    behaviour of :func:`hashlib` hexdigest output on different platforms.
    """
    # The digest must be the exact expected length.
    if len(digest) != HASH_HEX_LENGTH:
        return False

    # Every character must be a hex digit.
    for char in digest:
        if char not in _HEX_DIGITS:
            return False

    # All checks passed.
    return True


def check_total_size(raw: str) -> None:
    """Raise :class:`ManifestParseError` if ``raw`` is too large.

    The raw UTF-8 encoded length is compared against
    :data:`MAX_MANIFEST_TOTAL_BYTES` before any JSON parsing happens, so
    that a huge payload cannot cause excessive CPU or memory use.
    """
    # Measure the encoded size of the raw input.
    encoded_size = len(raw.encode("utf-8"))

    # Enforce the global size limit.
    if encoded_size > MAX_MANIFEST_TOTAL_BYTES:
        raise ManifestParseError(
            f"manifest exceeds maximum size of {MAX_MANIFEST_TOTAL_BYTES} bytes"
        )


def parse_json(raw: str) -> Any:
    """Parse ``raw`` as JSON, raising :class:`ManifestParseError` on failure."""
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ManifestParseError(f"manifest is not valid JSON: {exc}") from exc
    return data


def validate_object(data: Any) -> None:
    """Ensure the parsed JSON is a ``dict`` (a JSON object)."""
    if not isinstance(data, dict):
        raise ManifestParseError("manifest must be a JSON object")


def validate_files_list(data: dict[str, Any]) -> list[Any]:
    """Validate and return the ``files`` list from ``data``.

    Raises :class:`ManifestParseError` if ``files`` is missing, not a
    list, or carries more than :data:`MAX_MANIFEST_ENTRIES` entries.
    """
    # Extract the raw files value.
    raw_files = data.get("files")

    # It must be a list.
    if not isinstance(raw_files, list):
        raise ManifestParseError("manifest 'files' must be a list")

    # It must not carry too many entries.
    if len(raw_files) > MAX_MANIFEST_ENTRIES:
        raise ManifestParseError(
            f"manifest carries more than {MAX_MANIFEST_ENTRIES} entries"
        )

    # Return the validated list.
    return raw_files


def validate_each_entry(
    raw_files: list[Any],
) -> list[FileHash]:
    """Validate every entry in ``raw_files`` and build :class:`FileHash` list.

    Also enforces the cumulative size limit across all entries.
    """
    # Accumulate validated records here.
    files: list[FileHash] = []

    # Track the cumulative declared size across entries.
    total_size = 0

    # Walk every entry with its index for error messages.
    for index, item in enumerate(raw_files):
        # Each entry must be a JSON object.
        if not isinstance(item, dict):
            raise ManifestParseError(f"file entry {index} must be an object")

        # Validate and extract the path.
        path = item.get("path")
        if not isinstance(path, str) or not path:
            raise ManifestParseError(f"file entry {index} is missing 'path'")

        # Validate and extract the digest.
        digest = item.get("digest")
        if not isinstance(digest, str):
            raise ManifestParseError(f"file entry {index} is missing 'digest'")
        if not _is_hex_digest(digest):
            raise ManifestParseError(f"file entry {index} has a malformed digest")

        # Normalise the declared size, defaulting to 0 on bad input.
        size = item.get("size", 0)
        if isinstance(size, bool) or not isinstance(size, int):
            size = 0
        if size < 0:
            size = 0

        # Accumulate and enforce the cumulative size limit.
        total_size += size
        if total_size > MAX_MANIFEST_TOTAL_BYTES:
            raise ManifestParseError(
                f"manifest total file size exceeds "
                f"{MAX_MANIFEST_TOTAL_BYTES} bytes"
            )

        # Normalise the algorithm, defaulting to the module default.
        algorithm = item.get("algorithm", HASH_ALGORITHM)
        if not isinstance(algorithm, str) or not algorithm:
            algorithm = HASH_ALGORITHM

        # Normalise the mtime, defaulting to 0.0 on bad input.
        mtime = item.get("mtime", 0.0)
        if isinstance(mtime, bool) or not isinstance(mtime, (int, float)):
            mtime = 0.0

        # Build the record for this entry.
        record = FileHash(
            path=path,
            algorithm=algorithm,
            digest=digest,
            size=size,
            mtime=float(mtime),
        )

        # Append the record.
        files.append(record)

    # Return the validated records.
    return files


def validate_nonce(data: dict[str, Any]) -> str:
    """Validate and return the ``nonce`` from ``data``.

    The nonce must be a string of at least
    :data:`MIN_MANIFEST_NONCE_LENGTH` characters.
    """
    nonce = data.get("nonce")
    if not isinstance(nonce, str) or len(nonce) < MIN_MANIFEST_NONCE_LENGTH:
        raise ManifestParseError(
            f"manifest 'nonce' must be at least "
            f"{MIN_MANIFEST_NONCE_LENGTH} characters"
        )
    return nonce


def validate_signature(data: dict[str, Any]) -> str:
    """Validate and return the ``signature`` from ``data``.

    The signature must be a non-empty string.
    """
    signature = data.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ManifestParseError("manifest is missing a signature")
    return signature


def validate_version(data: dict[str, Any]) -> int:
    """Return the ``version`` from ``data``, defaulting on bad input."""
    version = data.get("version", MANIFEST_VERSION)
    if isinstance(version, bool) or not isinstance(version, int):
        version = MANIFEST_VERSION
    return version


def validate_generated_at(data: dict[str, Any]) -> str:
    """Return the ``generated_at`` from ``data``, defaulting on bad input."""
    generated_at = data.get("generated_at", "")
    if not isinstance(generated_at, str):
        generated_at = ""
    return generated_at


def validate_client_build(data: dict[str, Any]) -> str:
    """Return the ``client_build`` from ``data``, defaulting on bad input."""
    client_build = data.get("client_build", "")
    if not isinstance(client_build, str):
        client_build = ""
    return client_build


def construct_parsed_manifest(
    version: int,
    client_build: str,
    generated_at: str,
    nonce: str,
    files: list[FileHash],
    signature: str,
) -> IntegrityManifest:
    """Assemble an :class:`IntegrityManifest` from validated components."""
    manifest = IntegrityManifest(
        version=version,
        client_build=client_build,
        generated_at=generated_at,
        nonce=nonce,
        files=files,
        signature=signature,
    )
    return manifest


def return_parsed_manifest(
    manifest: IntegrityManifest,
) -> IntegrityManifest:
    """Return the parsed manifest unchanged."""
    return manifest


def parse_submitted_manifest(raw: str) -> IntegrityManifest:
    """Strictly parse a client-submitted manifest string.

    Raises :class:`ManifestParseError` when the payload is not a JSON
    object, ``files`` is missing or not a list, there are more than
    ``MAX_MANIFEST_ENTRIES`` entries, an entry lacks ``path``/``digest`` or
    carries a malformed digest, the ``nonce`` is shorter than
    ``MIN_MANIFEST_NONCE_LENGTH`` characters, or the ``signature`` is
    missing or empty.  Also validates total manifest size to prevent
    resource exhaustion.

    The implementation is decomposed into single-purpose validation
    helpers so each rule can be tested in isolation.
    """
    # Step 1: reject oversized payloads before parsing.
    check_total_size(raw)

    # Step 2: parse the JSON text.
    data = parse_json(raw)

    # Step 3: the top-level value must be an object.
    validate_object(data)

    # Step 4: validate the files list and entry count.
    raw_files = validate_files_list(data)

    # Step 5: validate each entry and build the record list.
    files = validate_each_entry(raw_files)

    # Step 6: validate the nonce.
    nonce = validate_nonce(data)

    # Step 7: validate the signature.
    signature = validate_signature(data)

    # Step 8: validate (with defaults) the remaining scalar fields.
    version = validate_version(data)
    generated_at = validate_generated_at(data)
    client_build = validate_client_build(data)

    # Step 9: assemble the manifest from validated components.
    manifest = construct_parsed_manifest(
        version=version,
        client_build=client_build,
        generated_at=generated_at,
        nonce=nonce,
        files=files,
        signature=signature,
    )

    # Step 10: hand the parsed manifest back to the caller.
    return return_parsed_manifest(manifest)


# ---------------------------------------------------------------------------
# Verdict comparison
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class IntegrityVerdict:
    """The result of comparing a manifest against expected digests.

    Attributes
    ----------
    ok:
        ``True`` when there are no mismatches and no missing paths.
    mismatches:
        Paths whose digest differs from the expected digest.
    missing:
        Expected paths that were absent from the manifest.
    unexpected:
        Paths the manifest reported that the server did not ask about.
        These are reported but never fail the verdict on their own.
    """

    ok: bool
    mismatches: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)


def verify_against_expected(
    manifest: IntegrityManifest, expected: dict[str, str]
) -> IntegrityVerdict:
    """Compare a manifest against a ``path -> digest`` expectations map.

    ``mismatches`` lists paths whose digest differs, ``missing`` lists
    expected paths absent from the manifest, and ``unexpected`` lists paths
    the manifest reported that the server did not ask about.  Unexpected
    paths are reported but never fail the verdict on their own.
    """
    # Index the manifest records by path for O(1) lookup.
    observed: dict[str, FileHash] = {}
    for record in manifest.files:
        observed[record.path] = record

    # Accumulate mismatches and missing paths.
    mismatches: list[str] = []
    missing: list[str] = []

    # Walk every expected path/digest pair.
    for path, digest in expected.items():
        # Look up the observed record for this path.
        record = observed.get(path)

        # No record means the path is missing.
        if record is None:
            missing.append(path)

        # A record whose digest differs (case-insensitively) is a mismatch.
        elif record.digest.lower() != digest.lower():
            mismatches.append(path)

    # Any observed path not in the expectations is unexpected.
    unexpected: list[str] = []
    for path in observed:
        if path not in expected:
            unexpected.append(path)

    # The verdict is ok only when there are no mismatches and no missing.
    ok = not mismatches and not missing

    # Assemble and return the verdict.
    verdict = IntegrityVerdict(
        ok=ok,
        mismatches=mismatches,
        missing=missing,
        unexpected=unexpected,
    )
    return verdict


# ---------------------------------------------------------------------------
# Misc helpers
# ---------------------------------------------------------------------------


def generate_nonce(length: int = 32) -> str:
    """Return a fresh URL-safe single-use nonce.

    ``length`` is the number of random bytes requested from
    :func:`secrets.token_urlsafe`; the returned string is roughly 1.3x
    that many characters.
    """
    nonce = secrets.token_urlsafe(length)
    return nonce


def iter_file_hashes(manifest: IntegrityManifest) -> Iterator[FileHash]:
    """Yield each file record in a manifest, for incremental scanning."""
    yield from manifest.files


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "HASH_ALGORITHM",
    "HASH_HEX_LENGTH",
    "MANIFEST_VERSION",
    "MAX_FILE_BYTES",
    "MAX_MANIFEST_ENTRIES",
    "MAX_MANIFEST_TOTAL_BYTES",
    "MIN_MANIFEST_NONCE_LENGTH",
    "FileHash",
    "IntegrityManifest",
    "IntegrityVerdict",
    "ManifestParseError",
    "build_manifest",
    "generate_nonce",
    "hash_bytes",
    "hash_file",
    "iter_file_hashes",
    "manifest_signing_payload",
    "parse_submitted_manifest",
    "sign_manifest",
    "verify_against_expected",
    "verify_manifest_signature",
]
