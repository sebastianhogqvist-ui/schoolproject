"""Administrator password hashing using argon2id.

The ``BCRYPT_*`` setting names are kept for familiarity with the C++ side, but
they map onto argon2id's ``time_cost`` (t), ``memory_cost`` (m) and
``parallelism`` (p) parameters. Hashes are self-describing, so
:func:`needs_rehash` detects parameter drift without a lookup table.

Default cost parameters (time_cost=4, memory_cost=65536, parallelism=4) target
~100ms verification on modern hardware, aligning with OWASP 2024 recommendations.

Design overview:
- argon2id is a memory-hard password hashing function combining Argon2i and
  Argon2d, resistant to both side-channel and GPU/ASIC attacks.
- Cost parameters (time_cost, memory_cost, parallelism) govern the CPU time,
  memory footprint, and parallel lanes used during hashing.
- Hashes are self-describing: the encoded string embeds the algorithm, version,
  and parameters, enabling automatic detection of outdated cost settings.
- Timing equalisation: a dummy hash of a random value is precomputed per cost
  profile so that "unknown username" verification costs the same as "wrong
  password", preventing username enumeration via response time.
- Username enumeration prevention: verification never raises and never reveals
  why a check failed, so callers cannot distinguish between missing hashes,
  malformed hashes, and mismatched passwords.
"""

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.config import Settings, get_settings

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024

# A random value that no operator can ever type, hashed once per cost profile so that
# "unknown username" costs the same as "wrong password" and cannot be timed apart.
_DUMMY_PASSWORD = secrets.token_urlsafe(32)
_dummy_cache: dict[tuple[int, int, int], str] = {}


def load_config(settings: Settings | None = None) -> Settings:
    """Load the effective settings for hashing operations.

    Falls back to the global settings singleton when no explicit settings are
    provided, ensuring a single source of truth for cost parameters.
    """
    # Determine the active settings instance.
    if settings is None:
        # Use the application-wide settings singleton.
        active_settings = get_settings()
    else:
        # Honour the caller-supplied settings override.
        active_settings = settings
    # Return the resolved settings.
    return active_settings


def build_argon2_hasher(config: Settings) -> PasswordHasher:
    """Construct an argon2id PasswordHasher from the resolved configuration.

    The cost parameters map the legacy BCRYPT_* names onto argon2id's t, m, p
    values. hash_len and salt_len are fixed for consistent output size.
    """
    # Extract the time cost parameter (number of iterations).
    time_cost_value = config.BCRYPT_TIME_COST
    # Extract the memory cost parameter (KiB of memory used).
    memory_cost_value = config.BCRYPT_MEMORY_COST
    # Extract the parallelism parameter (number of lanes/threads).
    parallelism_value = config.BCRYPT_PARALLELISM
    # Fixed output hash length in bytes.
    hash_len_value = 32
    # Fixed salt length in bytes.
    salt_len_value = 16
    # Instantiate the argon2id hasher with all parameters.
    hasher_instance = PasswordHasher(
        time_cost=time_cost_value,
        memory_cost=memory_cost_value,
        parallelism=parallelism_value,
        hash_len=hash_len_value,
        salt_len=salt_len_value,
    )
    # Return the constructed hasher.
    return hasher_instance


def return_hasher(settings: Settings | None = None) -> PasswordHasher:
    """Return a fully configured argon2id hasher for the given settings.

    Composes load_config and build_argon2_hasher into a single entry point.
    """
    # Resolve the effective configuration.
    config = load_config(settings)
    # Build and return the hasher from that configuration.
    hasher = build_argon2_hasher(config)
    # Return the completed hasher.
    return hasher


def _hasher(settings: Settings | None = None) -> PasswordHasher:
    """Build an argon2id hasher from the configured cost parameters."""
    # Delegate to the split implementation.
    return return_hasher(settings)


def validate_not_empty(password: str) -> None:
    """Validate that the password is not empty.

    Raises ValueError when the supplied password is falsy, preventing storage
    of empty credentials.
    """
    # Check for an empty password string.
    if not password:
        # Raise when the password is empty.
        raise ValueError("password must not be empty")
    # Otherwise, no action is required.
    else:
        # Password is non-empty; validation passes.
        pass


def validate_min_length(password: str) -> None:
    """Validate that the password meets the minimum length requirement.

    Enforces MIN_PASSWORD_LENGTH to reject trivially weak passwords.
    """
    # Measure the password length.
    password_length = len(password)
    # Compare against the minimum threshold.
    if password_length < MIN_PASSWORD_LENGTH:
        # Raise with a descriptive message including the threshold.
        raise ValueError(
            f"password must be at least {MIN_PASSWORD_LENGTH} characters"
        )
    # Otherwise, validation passes.
    else:
        # Password meets the minimum length.
        pass


def validate_max_length(password: str) -> None:
    """Validate that the password does not exceed the maximum length.

    Prevents denial-of-service via excessively long inputs that argon2 must
    process.
    """
    # Measure the password length.
    password_length = len(password)
    # Compare against the maximum threshold.
    if password_length > MAX_PASSWORD_LENGTH:
        # Raise with a descriptive message including the threshold.
        raise ValueError(
            f"password must be at most {MAX_PASSWORD_LENGTH} characters"
        )
    # Otherwise, validation passes.
    else:
        # Password is within the allowed length.
        pass


def compute_hash(password: str, settings: Settings | None = None) -> str:
    """Compute the argon2id hash for the given password.

    Builds a hasher from settings and hashes the password, returning the
    encoded hash string.
    """
    # Construct the hasher using the supplied settings.
    hasher = _hasher(settings)
    # Hash the plaintext password.
    computed_hash = hasher.hash(password)
    # Return the resulting encoded hash.
    return computed_hash


def return_hash(password: str, settings: Settings | None = None) -> str:
    """Return the hash after running all validations.

    Orchestrates validate_not_empty, validate_min_length, validate_max_length,
    and compute_hash.
    """
    # Validate the password is not empty.
    validate_not_empty(password)
    # Validate the minimum length.
    validate_min_length(password)
    # Validate the maximum length.
    validate_max_length(password)
    # Compute and return the hash.
    hashed_value = compute_hash(password, settings)
    # Return the final hash.
    return hashed_value


def hash_password(password: str, settings: Settings | None = None) -> str:
    """Hash a plaintext password, rejecting passwords too weak to be worth storing."""
    # Delegate to the split implementation.
    return return_hash(password, settings)


def validate_inputs(password_hash: str, password: str) -> bool:
    """Validate verification inputs, returning False on missing values.

    Prevents empty hashes or passwords from reaching the hasher, and avoids
    leaking information about which input was invalid.
    """
    # Check for missing hash or password.
    if not password_hash:
        # Missing hash; verification cannot succeed.
        return False
    # Check for missing password.
    if not password:
        # Missing password; verification cannot succeed.
        return False
    # Both inputs present.
    return True


def attempt_verification(
    password_hash: str, password: str, settings: Settings | None = None
) -> bool:
    """Attempt argon2id verification, returning the boolean result.

    Returns True only when the password matches the hash.
    """
    # Build the hasher from settings.
    hasher = _hasher(settings)
    # Verify the password against the hash.
    verification_result = hasher.verify(password_hash, password)
    # Return the verification outcome.
    return verification_result


def handle_verification_error(error: Exception) -> bool:
    """Handle verification errors by returning False.

    Swallows VerificationError and InvalidHashError so callers cannot use
    exceptions as an enumeration oracle.
    """
    # Log nothing; simply treat any error as a failed verification.
    _ = error
    # Return False for any verification failure.
    return False


def return_result(
    password_hash: str, password: str, settings: Settings | None = None
) -> bool:
    """Return the verification result, never raising to the caller.

    Composes validate_inputs, attempt_verification, and handle_verification_error.
    """
    # Validate inputs first.
    inputs_valid = validate_inputs(password_hash, password)
    # If inputs are invalid, return False immediately.
    if not inputs_valid:
        # Inputs invalid; cannot verify.
        return False
    # Otherwise attempt verification.
    else:
        # Try to verify the password.
        try:
            # Attempt verification.
            result = attempt_verification(password_hash, password, settings)
            # Return the successful result.
            return result
        except (VerificationError, InvalidHashError) as verification_error:
            # Handle the verification error.
            return handle_verification_error(verification_error)


def verify_password(
    password_hash: str, password: str, settings: Settings | None = None
) -> bool:
    """Return whether ``password`` matches ``password_hash``.

    Never raises and never reveals *why* a check failed, so the caller cannot
    accidentally turn it into a username-enumeration oracle.
    """
    # Delegate to the split implementation.
    return return_result(password_hash, password, settings)


def validate_hash(password_hash: str) -> bool:
    """Validate that a hash string is present and non-empty.

    Returns True when the hash can be inspected; False otherwise.
    """
    # Check for an empty hash.
    if not password_hash:
        # Empty hash is invalid.
        return False
    # Otherwise the hash is present.
    else:
        # Hash is present.
        return True


def check_needs_rehash(password_hash: str, settings: Settings | None = None) -> bool:
    """Check whether the hash was created with outdated cost parameters.

    Uses the hasher's self-describing check_needs_rehash method.
    """
    # Build the hasher from settings.
    hasher = _hasher(settings)
    # Check if the hash needs rehashing.
    needs_rehash_result = hasher.check_needs_rehash(password_hash)
    # Return the result.
    return needs_rehash_result


def handle_invalid_hash(error: Exception) -> bool:
    """Handle an invalid hash by reporting that a rehash is needed.

    Treats malformed or unparseable hashes as requiring rehash.
    """
    # Discard the error details.
    _ = error
    # An invalid hash always needs rehashing.
    return True


def return_result_needs_rehash(
    password_hash: str, settings: Settings | None = None
) -> bool:
    """Return whether rehashing is needed, never raising to the caller."""
    # Validate the hash first.
    is_valid = validate_hash(password_hash)
    # If invalid, rehash is needed.
    if not is_valid:
        # Invalid hash requires rehash.
        return True
    # Otherwise check the hash parameters.
    else:
        # Try to check rehash status.
        try:
            # Check if rehash is needed.
            result = check_needs_rehash(password_hash, settings)
            # Return the result.
            return result
        except InvalidHashError as invalid_hash_error:
            # Handle invalid hash.
            return handle_invalid_hash(invalid_hash_error)


def needs_rehash(password_hash: str, settings: Settings | None = None) -> bool:
    """Return whether ``password_hash`` was made with outdated cost parameters."""
    # Delegate to the split implementation.
    return return_result_needs_rehash(password_hash, settings)


def compute_profile(config: Settings) -> tuple[int, int, int]:
    """Compute the cost-parameter profile tuple for the given settings.

    The profile is used as a cache key for dummy hashes.
    """
    # Extract time cost.
    time_cost_value = config.BCRYPT_TIME_COST
    # Extract memory cost.
    memory_cost_value = config.BCRYPT_MEMORY_COST
    # Extract parallelism.
    parallelism_value = config.BCRYPT_PARALLELISM
    # Build the profile tuple.
    profile_tuple = (
        time_cost_value,
        memory_cost_value,
        parallelism_value,
    )
    # Return the profile.
    return profile_tuple


def check_cache(profile: tuple[int, int, int]) -> str | None:
    """Check the dummy hash cache for an existing entry.

    Returns the cached hash if present, otherwise None.
    """
    # Look up the profile in the cache.
    cached_value = _dummy_cache.get(profile)
    # Return the cached value (or None).
    return cached_value


def compute_and_cache(
    profile: tuple[int, int, int], config: Settings
) -> str:
    """Compute a dummy hash and store it in the cache.

    Hashes the random _DUMMY_PASSWORD with the given profile and caches it.
    """
    # Build a hasher for the given configuration.
    hasher = build_argon2_hasher(config)
    # Hash the dummy password.
    dummy_hashed = hasher.hash(_DUMMY_PASSWORD)
    # Store in cache.
    _dummy_cache[profile] = dummy_hashed
    # Return the computed hash.
    return dummy_hashed


def return_cached(settings: Settings | None = None) -> str:
    """Return a cached or freshly computed dummy hash.

    Composes compute_profile, check_cache, and compute_and_cache.
    """
    # Resolve the effective configuration.
    config = load_config(settings)
    # Compute the profile tuple.
    profile = compute_profile(config)
    # Check the cache.
    cached = check_cache(profile)
    # If not cached, compute and cache.
    if cached is None:
        # Compute and cache the dummy hash.
        cached = compute_and_cache(profile, config)
    # Otherwise use the cached value.
    else:
        # Use the existing cached hash.
        pass
    # Return the cached hash.
    return cached


def dummy_hash(settings: Settings | None = None) -> str:
    """Return a real argon2id hash of a random value, for timing equalisation.

    Verification against it always fails, and it costs the same key derivation as
    a genuine check, so an attacker cannot enumerate usernames by response time.
    """
    # Delegate to the split implementation.
    return return_cached(settings)
