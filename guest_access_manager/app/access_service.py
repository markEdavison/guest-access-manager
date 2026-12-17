"""Guest Access Manager orchestration for the A101 single-lock pilot.

The module is deliberately inert until a protected web action calls it.
Live guest programming and recurring management scheduling remain disabled
until the timed-code pilot has passed on the actual lock.
"""
import threading
from datetime import datetime, date, time, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import database as db
import lock_service as locks


PILOT_DOOR_ID = "A101_main"
PILOT_ENTITY_ID = "lock.a101_main"
PROPERTY_TIMEZONE = "America/Chicago"
PILOT_MINUTES = 15
_OPERATION_LOCK = threading.RLock()


def _property_zone():
    try:
        return ZoneInfo(PROPERTY_TIMEZONE)
    except ZoneInfoNotFoundError:
        raise ValueError("Property timezone data is unavailable") from None


def _local_datetime(value, tz):
    """Interpret stored property-local times; reject ambiguous DST times."""
    try:
        naive = datetime.fromisoformat(value)
    except (ValueError, TypeError):
        raise ValueError("Invalid property-local date and time") from None
    if naive.tzinfo is not None:
        raise ValueError("Reservation times must use property-local time")

    candidates = set()
    for fold in (0, 1):
        aware = naive.replace(tzinfo=tz, fold=fold)
        utc = aware.astimezone(timezone.utc)
        if utc.astimezone(tz).replace(tzinfo=None) == naive:
            candidates.add(utc)
    if len(candidates) != 1:
        raise ValueError("Choose an unambiguous local date and time")
    return candidates.pop()


def preview_guest_access(reservation_id):
    """Read-only access plan; never allocate a PIN or write to a lock."""
    plan = db.get_access_plan("guest", reservation_id)
    tz = _property_zone()
    start = _local_datetime(plan["checkin"], tz)
    end = _local_datetime(plan["checkout"], tz)
    if end <= start:
        raise ValueError("Checkout must follow check-in")

    doors = plan["doors"]
    unavailable = [
        door["door_id"] for door in doors
        if not door["entity_id"] or door["enabled"] != 1
    ]
    return {
        "reservation_id": plan["id"],
        "reservation_number": plan["reservation_number"],
        "status": plan["status"],
        "start": start.astimezone(tz).isoformat(),
        "end": end.astimezone(tz).isoformat(),
        "doors": doors,
        "door_count": len(doors),
        "unavailable_doors": unavailable,
        "all_doors_configured_and_enabled": bool(doors) and not unavailable,
        "live_programming_enabled": False
    }


def _pilot_plan(code_id, require_enabled=False):
    if type(code_id) is not int or code_id < 1:
        raise ValueError("Invalid management code ID")
    plan = db.get_access_plan("management", code_id)
    if not plan["code_name"].strip().upper().startswith("TEST "):
        raise ValueError("Create a management code named TEST A101")
    if plan["status"] != "Pending" or plan["enabled"]:
        raise ValueError("Only a pending, inactive test code can be used")
    if not plan["has_pin"]:
        raise ValueError("Test PIN is unavailable")
    if len(plan["doors"]) != 1:
        raise ValueError("Select only the A101 Main test lock")

    door = plan["doors"][0]
    if (
        door["door_id"] != PILOT_DOOR_ID
        or door["entity_id"] != PILOT_ENTITY_ID
    ):
        raise ValueError("Pilot is restricted to A101 Main")
    if require_enabled and door["enabled"] != 1:
        raise ValueError("Enable A101 Main in Lock Management first")
    return plan, door


def _pilot_window(plan, now=None):
    """Use a bounded test window within the configured management policy."""
    tz = _property_zone()
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("Current time must be timezone-aware")

    # Begin at a whole minute at least one minute in the future.
    start = (now.astimezone(timezone.utc) + timedelta(minutes=2)).replace(
        second=0, microsecond=0
    )
    start_local = start.astimezone(tz)
    day = start_local.date()

    effective = date.fromisoformat(plan["effective_date"])
    expiration = (
        date.fromisoformat(plan["expiration_date"])
        if plan["expiration_date"] else None
    )
    allowed_days = set(plan["allowed_days"].split(","))
    if (
        day < effective or (expiration and day > expiration)
        or str(day.isoweekday()) not in allowed_days
    ):
        raise ValueError("The test is outside the configured access days")

    if plan["all_day"]:
        close_local = datetime.combine(day + timedelta(days=1), time.min)
    else:
        opening = time.fromisoformat(plan["start_time"])
        closing = time.fromisoformat(plan["end_time"])
        if opening >= closing:
            raise ValueError("Invalid daily access hours")
        open_utc = _local_datetime(
            datetime.combine(day, opening).isoformat(), tz
        )
        if start < open_utc:
            raise ValueError("The test is outside the configured access hours")
        close_local = datetime.combine(day, closing)

    close_utc = _local_datetime(close_local.isoformat(), tz)
    end = min(start + timedelta(minutes=PILOT_MINUTES), close_utc)
    if end - start < timedelta(minutes=2):
        raise ValueError("At least two minutes of allowed access are required")
    return start, end


def get_management_pilot_status(code_id):
    """Return test status and available actions, without a PIN."""
    with _OPERATION_LOCK:
        plan, door = _pilot_plan(code_id)
        state = door["programming_status"]
        return {
            "code_id": code_id,
            "name": plan["code_name"],
            "lock_code_name": locks.management_code_name(code_id),
            "door": door,
            "can_program": door["enabled"] == 1
                and state in ("Pending", "Removed"),
            "can_remove": state in ("Programmed", "Uncertain")
                and bool(door["schlage_code_id"]),
            "can_reconcile": state == "Uncertain",
            "max_test_minutes": PILOT_MINUTES,
            "timezone": PROPERTY_TIMEZONE
        }


def _restore_unwritten_claim(code_id, operation_id, prior):
    """Restore the previous state after a proven pre-command rejection."""
    connection = db.get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("""
                UPDATE management_code_doors
                SET programming_status = ?,
                    schlage_code_id = ?,
                    pin_verified = ?,
                    removed_at = ?,
                    operation_id = NULL,
                    last_error = 'Preflight rejected; no command sent'
                WHERE management_code_id = ? AND door_id = ?
                    AND programming_status = 'Programming'
                    AND operation_id = ?
            """, (
                prior["programming_status"], prior["schlage_code_id"],
                prior["pin_verified"], prior["removed_at"],
                code_id, PILOT_DOOR_ID, operation_id
            ))
            if cursor.rowcount != 1:
                raise RuntimeError("Unable to restore programming claim")
    finally:
        connection.close()


def _finish(code_id, op, outcome, **kwargs):
    db.finish_lock_operation(
        "management", code_id, PILOT_DOOR_ID, op["operation_id"],
        outcome, **kwargs
    )


def _record_uncertain(code_id, op):
    try:
        _finish(code_id, op, "Uncertain")
    except Exception:
        # If the database is unavailable, the next startup will recover
        # the claimed operation as Uncertain. Never declare it successful.
        raise RuntimeError(
            "Unable to record lock result; inspect A101 before retrying"
        ) from None


def program_management_pilot(code_id):
    """Program a temporary PIN on the sole installed test lock.

    Must be invoked only by an authenticated, CSRF-protected POST action.
    The UI must obtain explicit confirmation before calling this function.
    No code is issued to a guest, and no recurring policy is activated.
    """
    with _OPERATION_LOCK:
        plan, prior = _pilot_plan(code_id, require_enabled=True)
        if prior["programming_status"] not in ("Pending", "Removed"):
            raise ValueError("Remove or reconcile the existing test first")
        start, end = _pilot_window(plan)

        # Claim the door before the first possible write to Home Assistant.
        op = db.begin_lock_operation(
            "management", code_id, PILOT_DOOR_ID, "program"
        )
        # Re-read the policy after claiming the record. A concurrent
        # configuration edit must not let us program a stale schedule.
        try:
            claimed, _ = _pilot_plan(code_id, require_enabled=True)
            policy_fields = (
                "code_name", "allowed_days", "all_day", "start_time",
                "end_time", "effective_date", "expiration_date"
            )
            if any(claimed[key] != plan[key] for key in policy_fields):
                raise ValueError("Test configuration changed; try again")
            # Validate the original short window under the claimed policy.
            if end <= datetime.now(timezone.utc):
                raise ValueError("Test window expired; try again")
        except Exception:
            _restore_unwritten_claim(code_id, op["operation_id"], prior)
            return {"success": False, "status": "Rejected",
                    "message": "Test configuration changed; try again"}

        try:
            pin = db.get_operation_pin(
                "management", code_id, PILOT_DOOR_ID, op["operation_id"]
            )
            # Program the native time window. Never fall back to a
            # permanent code if the installed HA/lock cannot schedule it.
            result = locks.program_lock_code(
                PILOT_ENTITY_ID, locks.management_code_name(code_id),
                pin, start, end, allow_permanent=False
            )
        except Exception:
            _record_uncertain(code_id, op)
            return {
                "success": False, "status": "Uncertain",
                "message": "Test result could not be established; inspect A101"
            }

        if (
            result["success"] and result["pin_verified"]
            and result["schedule_verified"] and result["code_id"]
        ):
            try:
                _finish(
                    code_id, op, "Programmed",
                    schlage_code_id=result["code_id"], pin_verified=True
                )
            except Exception:
                # The code may already exist. Try to remove only the
                # newly verified code, then require a manual status review.
                try:
                    locks.remove_lock_code(
                        PILOT_ENTITY_ID, locks.management_code_name(code_id),
                        result["code_id"]
                    )
                except Exception:
                    pass
                _record_uncertain(code_id, op)
                return {
                    "success": False, "status": "Uncertain",
                    "message": "Could not save the verified result; inspect A101"
                }
            tz = _property_zone()
            return {
                "success": True, "status": "Programmed",
                "message": "Temporary PIN and access window verified by Home Assistant",
                "start": start.astimezone(tz).isoformat(),
                "end": end.astimezone(tz).isoformat(),
                "code_id": code_id
            }

        if result["status"] == "Rejected" and result["command_sent"] is False:
            _restore_unwritten_claim(code_id, op["operation_id"], prior)
            return {
                "success": False, "status": "Rejected",
                "message": result["message"]
            }

        _record_uncertain(code_id, op)
        return {
            "success": False, "status": "Uncertain",
            "message": result["message"]
        }


def remove_management_pilot(code_id):
    """Remove the verified managed PIN, preserving all unrelated codes."""
    with _OPERATION_LOCK:
        _, door = _pilot_plan(code_id)
        if door["programming_status"] == "Removed":
            return {"success": True, "status": "Removed",
                    "message": "Test code already removed"}
        op = db.begin_lock_operation(
            "management", code_id, PILOT_DOOR_ID, "remove"
        )
        try:
            result = locks.remove_lock_code(
                PILOT_ENTITY_ID, locks.management_code_name(code_id),
                op["schlage_code_id"]
            )
        except Exception:
            _record_uncertain(code_id, op)
            return {"success": False, "status": "Uncertain",
                    "message": "Removal result unknown; inspect A101"}
        if result["success"]:
            _finish(code_id, op, "Removed")
            return {"success": True, "status": "Removed",
                    "message": "Test code absence verified by Home Assistant"}
        _record_uncertain(code_id, op)
        return {"success": False, "status": "Uncertain",
                "message": result["message"]}


def reconcile_management_pilot(code_id):
    """Read-only lock reconciliation of an uncertain test operation.

    Only verified absence of the name, saved ID and PIN permits clearing
    the uncertain state. Never adopt or delete a code with unknown ownership.
    """
    with _OPERATION_LOCK:
        _, door = _pilot_plan(code_id)
        if door["programming_status"] != "Uncertain":
            raise ValueError("Only an uncertain test requires reconciliation")

        name = locks.management_code_name(code_id)
        pin = db.get_management_code_pin(code_id)
        locks.require_available_lock(PILOT_ENTITY_ID)
        # Internal service boundary: the raw list never leaves this function.
        codes = locks._read_codes(PILOT_ENTITY_ID)
        if any(not locks._is_pin(code["code"]) for code in codes):
            raise ValueError("PINs on the lock could not be checked")
        if any(
            code["name"].casefold() == name.casefold()
            or code["id"] == door["schlage_code_id"]
            or locks._same_pin(code["code"], pin)
            for code in codes
        ):
            return {
                "success": False, "status": "Uncertain",
                "message": "Code or PIN still present; review the test code on A101"
            }

        connection = db.get_connection()
        try:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute("""
                    UPDATE management_code_doors
                    SET programming_status = 'Removed',
                        pin_verified = 0,
                        removed_at = CURRENT_TIMESTAMP,
                        last_error = NULL,
                        operation_id = NULL
                    WHERE management_code_id = ? AND door_id = ?
                        AND programming_status = 'Uncertain'
                        AND operation_id IS NULL
                """, (code_id, PILOT_DOOR_ID))
                if cursor.rowcount != 1:
                    raise RuntimeError("Test status changed; try checking again")
        finally:
            connection.close()
        return {"success": True, "status": "Removed",
                "message": "Test PIN is absent; uncertain status cleared"}
