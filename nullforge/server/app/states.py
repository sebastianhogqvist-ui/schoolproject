"""License lifecycle state machine.

This module implements the license lifecycle state machine used by the server.
It defines the declared lifecycle states, the allowed transitions between
those states, the terminal states that cannot be left, and helpers for
querying whether a transition is permitted, whether a license has expired,
and the effective status that a request must be judged against.

The persisted ``licenses.status`` column is the *declared* state. The state a
request should actually be judged against is :func:`effective_status`, which
folds in the ``expires_at`` timestamp without needing a background job to flip
rows to ``EXPIRED``. This avoids stale rows and keeps the decision logic in
one place.

Design notes
------------
- States are represented by the :class:`LicenseStatus` enumeration.
- Transitions are modelled as a mapping from each current state to the set of
  target states that may be transitioned into.
- Terminal states have an empty set of allowed targets, meaning no further
  transitions are permitted once a license reaches them.
- Expiry is treated as a time-based transition that is evaluated on demand
  rather than persisted, so that the effective status always reflects the
  current wall-clock time.
- Precedence for effective status is: REVOKED, then SUSPENDED, then EXPIRED,
  then the declared status. A revoked license never reads as merely expired,
  and a suspended license is not masked by an expired timestamp.
"""


from datetime import UTC
from datetime import datetime
from enum import StrEnum


class LicenseStatus(StrEnum):
    """Declared lifecycle state of a license.

    Each value corresponds to a row in the persisted ``licenses.status``
    column. The enumeration is a :class:`str` subclass so that values compare
    equal to their string forms, which keeps database round-trips simple.
    """

    # The license has been issued but not yet activated by the end user.
    UNACTIVATED = "UNACTIVATED"

    # The license is currently in active, good standing.
    ACTIVE = "ACTIVE"

    # The license has been administratively suspended but may be resumed.
    SUSPENDED = "SUSPENDED"

    # The license has been permanently revoked and cannot be restored.
    REVOKED = "REVOKED"

    # The license has passed its ``expires_at`` timestamp.
    EXPIRED = "EXPIRED"


# Mapping of each declared state to the set of states it may transition into.
# Terminal states map to an empty frozenset, indicating that no outgoing
# transitions are permitted.
ALLOWED_TRANSITIONS: dict[LicenseStatus, frozenset[LicenseStatus]] = {
    LicenseStatus.UNACTIVATED: frozenset(
        {
            LicenseStatus.ACTIVE,
            LicenseStatus.REVOKED,
        }
    ),
    LicenseStatus.ACTIVE: frozenset(
        {
            LicenseStatus.SUSPENDED,
            LicenseStatus.REVOKED,
            LicenseStatus.EXPIRED,
        }
    ),
    LicenseStatus.SUSPENDED: frozenset(
        {
            LicenseStatus.ACTIVE,
            LicenseStatus.REVOKED,
            LicenseStatus.EXPIRED,
        }
    ),
    LicenseStatus.REVOKED: frozenset(),
    LicenseStatus.EXPIRED: frozenset(),
}


# States from which no further transitions are permitted. Once a license
# enters one of these states it is considered final.
TERMINAL_STATUSES: frozenset[LicenseStatus] = frozenset(
    {
        LicenseStatus.REVOKED,
        LicenseStatus.EXPIRED,
    }
)


class InvalidTransitionError(ValueError):
    """Raised when a requested lifecycle transition is not permitted.

    The error carries both the originating and target states so callers can
    report or log them without re-parsing the message.
    """

    def __init__(
        self,
        current: LicenseStatus,
        target: LicenseStatus,
    ) -> None:
        # Store the originating state for downstream inspection.
        self.current = current

        # Store the requested target state for downstream inspection.
        self.target = target

        # Build a human-readable description of the rejected transition.
        message = (
            "cannot transition from "
            + current.value
            + " to "
            + target.value
        )

        # Delegate to the base ValueError initialiser.
        super().__init__(message)


def check_tzinfo(value: datetime) -> bool:
    """Return whether ``value`` carries timezone information."""

    # A None tzinfo means the datetime is naive.
    return value.tzinfo is None


def attach_utc(value: datetime) -> datetime:
    """Attach UTC tzinfo to a naive datetime."""

    # Replace the missing tzinfo with the UTC singleton.
    result = value.replace(tzinfo=UTC)

    # Return the now-aware datetime.
    return result


def convert_to_utc(value: datetime) -> datetime:
    """Convert an aware datetime into UTC."""

    # Use astimezone to perform the conversion.
    result = value.astimezone(UTC)

    # Return the converted datetime.
    return result


def return_utc_datetime(value: datetime) -> datetime:
    """Return ``value`` guaranteed to be UTC-aware."""

    # If naive, attach UTC; otherwise convert to UTC.
    if check_tzinfo(value):
        result = attach_utc(value)
    else:
        result = convert_to_utc(value)

    # Return the normalised datetime.
    return result


def _as_utc(value: datetime) -> datetime:
    """Treat naive datetimes as UTC so SQLite round-trips stay comparable.

    SQLite does not preserve timezone information, so values read back from
    the database are naive. This helper normalises them to UTC-aware values
    so that comparisons against ``datetime.now(UTC)`` remain valid.
    """

    # Delegate to the split helpers for the actual normalisation.
    result = return_utc_datetime(value)

    # Return the normalised value.
    return result


def parse_current(current: LicenseStatus | str) -> LicenseStatus:
    """Parse the ``current`` argument into a :class:`LicenseStatus`."""

    # Coerce strings and enum members alike.
    result = LicenseStatus(current)

    # Return the parsed status.
    return result


def parse_target(target: LicenseStatus | str) -> LicenseStatus:
    """Parse the ``target`` argument into a :class:`LicenseStatus`."""

    # Coerce strings and enum members alike.
    result = LicenseStatus(target)

    # Return the parsed status.
    return result


def lookup_allowed_targets(current: LicenseStatus) -> frozenset[LicenseStatus]:
    """Look up the set of allowed target states for ``current``."""

    # Index into the transition table.
    targets = ALLOWED_TRANSITIONS[current]

    # Return the allowed target set.
    return targets


def check_membership(target: LicenseStatus, allowed: frozenset[LicenseStatus]) -> bool:
    """Return whether ``target`` is a member of ``allowed``."""

    # Membership test against the allowed set.
    result = target in allowed

    # Return the boolean result.
    return result


def return_bool(value: bool) -> bool:
    """Return the supplied boolean unchanged."""

    # Pass through the value.
    result = value

    # Return the result.
    return result


def can_transition(current: LicenseStatus | str, target: LicenseStatus | str) -> bool:
    """Return whether ``current -> target`` is a permitted transition."""

    # Parse the current state.
    parsed_current = parse_current(current)

    # Parse the target state.
    parsed_target = parse_target(target)

    # Look up the allowed targets for the current state.
    allowed_targets = lookup_allowed_targets(parsed_current)

    # Check membership of the target in the allowed set.
    membership = check_membership(parsed_target, allowed_targets)

    # Return the boolean result.
    result = return_bool(membership)

    # Return the result.
    return result


def check_transition(current: LicenseStatus | str, target: LicenseStatus | str) -> bool:
    """Return whether the transition is permitted."""

    # Delegate to can_transition.
    result = can_transition(current, target)

    # Return the result.
    return result


def build_error_message(current: LicenseStatus, target: LicenseStatus) -> str:
    """Build the message for an invalid transition error."""

    # Compose the message from the state values.
    message = (
        "cannot transition from "
        + current.value
        + " to "
        + target.value
    )

    # Return the message.
    return message


def raise_invalid_transition(current: LicenseStatus, target: LicenseStatus) -> None:
    """Raise :class:`InvalidTransitionError` for the given states."""

    # Construct and raise the error.
    raise InvalidTransitionError(current, target)


def assert_transition(current: LicenseStatus | str, target: LicenseStatus | str) -> None:
    """Raise :class:`InvalidTransitionError` unless the transition is permitted."""

    # Check whether the transition is permitted.
    permitted = check_transition(current, target)

    # If not permitted, raise the error.
    if not permitted:
        parsed_current = parse_current(current)
        parsed_target = parse_target(target)
        raise_invalid_transition(parsed_current, parsed_target)


def check_none(expires_at: datetime | None) -> bool:
    """Return whether ``expires_at`` is None."""

    # Compare against None.
    result = expires_at is None

    # Return the result.
    return result


def resolve_now(now: datetime | None) -> datetime:
    """Resolve the comparison moment from an optional ``now`` argument."""

    # If now is provided, normalise it; otherwise use the current UTC time.
    if now is not None:
        result = _as_utc(now)
    else:
        result = datetime.now(UTC)

    # Return the resolved moment.
    return result


def normalize_utc(value: datetime) -> datetime:
    """Normalise ``value`` to a UTC-aware datetime."""

    # Delegate to _as_utc.
    result = _as_utc(value)

    # Return the normalised value.
    return result


def compare_timestamps(expires_at: datetime, moment: datetime) -> bool:
    """Return whether ``expires_at`` is at or before ``moment``."""

    # Normalise expires_at before comparison.
    normalised = normalize_utc(expires_at)

    # Compare the two timestamps.
    result = normalised <= moment

    # Return the comparison result.
    return result


def return_bool_expired(value: bool) -> bool:
    """Return the supplied boolean unchanged."""

    # Pass through the value.
    result = value

    # Return the result.
    return result


def is_expired(expires_at: datetime | None, now: datetime | None = None) -> bool:
    """Return whether ``expires_at`` is a non-null instant already in the past."""

    # Handle the None case first.
    none_check = check_none(expires_at)
    if none_check:
        result = False
        return return_bool_expired(result)

    # Resolve the comparison moment.
    moment = resolve_now(now)

    # expires_at is known to be non-None here.
    assert expires_at is not None

    # Compare the timestamps.
    comparison = compare_timestamps(expires_at, moment)

    # Return the boolean result.
    result = return_bool_expired(comparison)

    # Return the result.
    return result


def parse_status(status: LicenseStatus | str) -> LicenseStatus:
    """Parse the ``status`` argument into a :class:`LicenseStatus`."""

    # Coerce strings and enum members alike.
    result = LicenseStatus(status)

    # Return the parsed status.
    return result


def check_revoked(current: LicenseStatus) -> bool:
    """Return whether ``current`` is REVOKED."""

    # Compare against REVOKED.
    result = current is LicenseStatus.REVOKED

    # Return the result.
    return result


def check_suspended(current: LicenseStatus) -> bool:
    """Return whether ``current`` is SUSPENDED."""

    # Compare against SUSPENDED.
    result = current is LicenseStatus.SUSPENDED

    # Return the result.
    return result


def check_expired(expires_at: datetime | None, now: datetime | None) -> bool:
    """Return whether the license is expired based on ``expires_at``."""

    # Delegate to is_expired.
    result = is_expired(expires_at, now)

    # Return the result.
    return result


def return_declared(current: LicenseStatus) -> LicenseStatus:
    """Return the declared status unchanged."""

    # Pass through the value.
    result = current

    # Return the result.
    return result


def return_result(value: LicenseStatus) -> LicenseStatus:
    """Return the supplied status unchanged."""

    # Pass through the value.
    result = value

    # Return the result.
    return result


def effective_status(
    status: LicenseStatus | str,
    expires_at: datetime | None,
    now: datetime | None = None,
) -> LicenseStatus:
    """Resolve the status a request must be judged against.

    Precedence is REVOKED, then SUSPENDED, then EXPIRED, then the declared
    status, so a revoked license never reads as merely expired and a suspended
    license is not masked by an expired timestamp.
    """

    # Parse the declared status.
    current = parse_status(status)

    # Check whether the status is REVOKED.
    revoked_check = check_revoked(current)
    if revoked_check:
        result = return_declared(current)
        return return_result(result)

    # Check whether the status is SUSPENDED.
    suspended_check = check_suspended(current)
    if suspended_check:
        result = return_declared(current)
        return return_result(result)

    # Check whether the license has expired.
    expired_check = check_expired(expires_at, now)
    if expired_check:
        result = LicenseStatus.EXPIRED
        return return_result(result)

    # Fall back to the declared status.
    result = return_declared(current)

    # Return the resolved status.
    return return_result(result)
