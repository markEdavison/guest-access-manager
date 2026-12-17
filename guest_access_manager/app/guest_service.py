"""Reservation-wide Schlage access orchestration.

No operations run at import time. The production gate remains off until
physical keypad validation and multi-lock deployment testing are complete.
The HTTP interface must call these routines through an authenticated,
confirmed action, and should run long operations in a background worker.
"""
from datetime import datetime, timezone

import database as db
import lock_service as locks
from access_service import (
    _OPERATION_LOCK,
    _property_zone,
    _local_datetime,
    preview_guest_access
)


# Deliberate release gate. Do not turn this on for real guests until the
# physical keypad test and multi-door acceptance tests have passed.
GUEST_LIVE_PROGRAMMING_ENABLED = False


def _window(plan, require_unexpired=True):
    tz = _property_zone()
    start = _local_datetime(plan["checkin"], tz)
    end = _local_datetime(plan["checkout"], tz)

    if start >= end:
        raise ValueError("Checkout must be after check-in")
    if require_unexpired and end <= datetime.now(timezone.utc):
        raise ValueError("The reservation has already ended")
    return start, end


def get_guest_access_status(reservation_id):
    """Read-only dashboard status; does not contact locks or expose a PIN."""
    plan = preview_guest_access(reservation_id)
    state = plan["status"]
    expired = datetime.fromisoformat(plan["end"]) <= datetime.now(timezone.utc)
    doors = plan["doors"]
    verified = sum(
        door["programming_status"] == "Programmed"
        and door["pin_verified"] == 1
        and bool(door["schlage_code_id"])
        for door in doors
    )
    plan.update({
        "live_programming_enabled": GUEST_LIVE_PROGRAMMING_ENABLED,
        "verified_door_count": verified,
        "can_program": (
            GUEST_LIVE_PROGRAMMING_ENABLED
            and state == "Pending"
            and plan["all_doors_configured_and_enabled"]
            and not expired
        ),
        "can_reveal": (
            GUEST_LIVE_PROGRAMMING_ENABLED
            and state == "Scheduled"
            and bool(doors) and verified == len(doors)
            and plan["all_doors_configured_and_enabled"]
            and not expired
        ),
        "can_remove": state in ("Scheduled", "Review"),
        "expired": expired
    })
    return plan


def _result(success, status, message, reservation_id, **details):
    # Caller may display this JSON to staff; never include PINs.
    return {
        "success": success,
        "status": status,
        "message": message,
        "reservation_id": reservation_id,
        **details
    }


def _mark_review(reservation_id):
    try:
        db.mark_guest_access_review(reservation_id)
    except Exception:
        raise RuntimeError(
            "Could not record guest access status; inspect the locks before retrying"
        ) from None


def _finish_uncertain(reservation_id, door_id, operation_id):
    try:
        db.finish_lock_operation(
            "guest", reservation_id, door_id, operation_id, "Uncertain"
        )
    except Exception:
        # A claimed operation remains recoverable as Uncertain on restart.
        _mark_review(reservation_id)
        raise RuntimeError(
            "Unable to save lock operation result; inspect locks before retrying"
        ) from None


def _verify_absence(entity_id, name, pin, expected_id):
    """True only if the code name, original ID and PIN are all absent."""
    locks.require_available_lock(entity_id)
    codes = locks._read_codes(entity_id)

    # Missing or masked PIN values cannot prove absence.
    if any(not locks._is_pin(code["code"]) for code in codes):
        return False

    return not any(
        code["name"].casefold() == name.casefold()
        or (expected_id is not None and code["id"] == expected_id)
        or locks._same_pin(code["code"], pin)
        for code in codes
    )


def _verify_programmed(door, name, pin, window):
    """Independently confirm all stored attributes of a programmed door."""
    locks.require_available_lock(door["entity_id"])
    codes = locks._read_codes(door["entity_id"])
    code = locks._find_code(codes, name)
    if code is None:
        return False
    if any(not locks._is_pin(entry["code"]) for entry in codes):
        return False
    matches = [entry for entry in codes if locks._same_pin(entry["code"], pin)]
    return (
        len(matches) == 1
        and code["id"] == door["schlage_code_id"]
        and matches[0]["id"] == code["id"]
        and locks._same_pin(code["code"], pin)
        and code["disabled"] is False
        and locks._schedule_matches(code, window)
    )


def _preflight(doors, name, pin):
    """Inspect every door before the first physical programming command.

    Return (error, unknown_managed_name). Existing code names are never
    adopted. A PIN collision with another name can be solved by allocating
    a new PIN, but a managed-name collision needs manual ownership review.
    """
    for door in doors:
        try:
            locks.require_available_lock(door["entity_id"])
            codes = locks._read_codes(door["entity_id"])
        except locks.LockServiceError:
            return ("Unable to verify a required lock: " + door["door_id"], False)

        if any(code["name"].casefold() == name.casefold() for code in codes):
            return ("An existing managed code needs review: " + door["door_id"], True)
        if any(not locks._is_pin(code["code"]) for code in codes):
            return ("Unable to check existing PINs: " + door["door_id"], False)
        if any(locks._same_pin(code["code"], pin) for code in codes):
            return ("PIN conflicts with an existing lock code: " + door["door_id"], False)
    return None, False


def program_guest_access(reservation_id):
    """Prepare all assigned locks with one PIN and the exact stay window.

    The date of programming is independent of check-in. Future stays can
    be programmed whenever confirmed; a stay that has already checked in
    can still be programmed if its checkout is in the future.
    """
    if not GUEST_LIVE_PROGRAMMING_ENABLED:
        raise ValueError("Live guest programming is disabled pending pilot verification")

    with _OPERATION_LOCK:
        original = db.get_access_plan("guest", reservation_id)
        window = _window(original)
        if original["status"] != "Pending":
            raise ValueError("Reservation is not pending")

        name = locks.guest_code_name(reservation_id)

        # Freeze the reservation and allocate one encrypted PIN for it.
        db.prepare_guest_access(reservation_id)
        try:
            plan = db.get_access_plan("guest", reservation_id)
            if (
                plan["checkin"] != original["checkin"]
                or plan["checkout"] != original["checkout"]
                or {d["door_id"] for d in plan["doors"]}
                != {d["door_id"] for d in original["doors"]}
            ):
                db.release_unwritten_guest_preparation(reservation_id)
                return _result(
                    False, "Pending", "Reservation changed; confirm the new details",
                    reservation_id
                )
            pin = db.get_guest_access_pin(reservation_id)
            error, name_collision = _preflight(plan["doors"], name, pin)
            if error:
                if name_collision:
                    _mark_review(reservation_id)
                    return _result(False, "Review", error, reservation_id)
                db.release_unwritten_guest_preparation(reservation_id)
                return _result(False, "Pending", error + ". No lock was changed.",
                               reservation_id)
        except Exception:
            # At this point no lock command has been sent. If preparation
            # could not be safely released, require review instead.
            try:
                db.release_unwritten_guest_preparation(reservation_id)
            except Exception:
                _mark_review(reservation_id)
                return _result(False, "Review",
                               "Unable to resolve guest preparation",
                               reservation_id)
            return _result(False, "Pending", "Guest preflight failed; no code sent",
                           reservation_id)

        # Use the same schedule on every door. Send one command at a time.
        # No HTTP/UI thread should run this synchronously for many locks.
        for door in plan["doors"]:
            door_id = door["door_id"]
            op = None

            # A long operation could reach checkout before all doors finish.
            if window[1] <= datetime.now(timezone.utc):
                return _rollback_preparation(reservation_id, "Reservation window ended")

            try:
                op = db.begin_lock_operation("guest", reservation_id, door_id, "program")
                operation_pin = db.get_operation_pin(
                    "guest", reservation_id, door_id, op["operation_id"]
                )
                if operation_pin != pin:
                    db.abort_guest_unwritten_operation(
                        reservation_id, door_id, op["operation_id"]
                    )
                    return _rollback_preparation(reservation_id, "Guest PIN changed")
            except Exception:
                if op is not None:
                    try:
                        db.abort_guest_unwritten_operation(
                            reservation_id, door_id, op["operation_id"]
                        )
                    except Exception:
                        _mark_review(reservation_id)
                        return _result(False, "Review",
                                      "Lock claim needs recovery", reservation_id)
                return _rollback_preparation(reservation_id, "Unable to claim " + door_id)

            try:
                result = locks.program_lock_code(
                    door["entity_id"], name, operation_pin, window[0], window[1],
                    allow_permanent=False, notify_on_use=False
                )
            except Exception:
                _finish_uncertain(reservation_id, door_id, op["operation_id"])
                return _rollback_preparation(reservation_id, "Uncertain result: " + door_id)

            if (
                result["success"] and result["pin_verified"]
                and result["schedule_verified"] and result["code_id"]
            ):
                try:
                    db.finish_lock_operation(
                        "guest", reservation_id, door_id, op["operation_id"],
                        "Programmed", schlage_code_id=result["code_id"],
                        pin_verified=True
                    )
                except Exception:
                    # This particular code ID was verified as newly created.
                    # Try guarded cleanup before requiring operator review.
                    try:
                        locks.remove_lock_code(door["entity_id"], name, result["code_id"])
                    except Exception:
                        pass
                    try:
                        _finish_uncertain(reservation_id, door_id, op["operation_id"])
                    except Exception:
                        pass
                    _mark_review(reservation_id)
                    return _result(False, "Review",
                                   "Unable to record a verified lock result; inspect locks",
                                   reservation_id)
                continue

            if result["status"] == "Rejected" and result["command_sent"] is False:
                db.abort_guest_unwritten_operation(
                    reservation_id, door_id, op["operation_id"]
                )
            else:
                _finish_uncertain(reservation_id, door_id, op["operation_id"])

            return _rollback_preparation(reservation_id, "Programming failed: " + door_id)

        # Verify all assigned doors again before making the PIN available.
        # A single success or a partial set must not issue a guest PIN.
        try:
            current = db.get_access_plan("guest", reservation_id)
            for door in current["doors"]:
                if not _verify_programmed(door, name, pin, window):
                    return _rollback_preparation(
                        reservation_id, "Final verification failed: " + door["door_id"]
                    )
            if window[1] <= datetime.now(timezone.utc):
                return _rollback_preparation(reservation_id, "Reservation window ended")
            db.finish_guest_access_programming(reservation_id)
        except Exception:
            return _rollback_preparation(reservation_id, "Final verification did not complete")

        return _result(
            True, "Scheduled", "All assigned locks verified", reservation_id,
            verified_door_count=len(plan["doors"]),
            start=window[0].astimezone(_property_zone()).isoformat(),
            end=window[1].astimezone(_property_zone()).isoformat()
        )


def _rollback_preparation(reservation_id, message):
    """Clear all known guest changes; never reallocate while uncertain."""
    try:
        result = remove_guest_access(reservation_id, "Pending")
    except Exception:
        _mark_review(reservation_id)
        return _result(
            False, "Review", message + "; access clearance requires review",
            reservation_id
        )

    return _result(
        False, result["status"],
        message + (
            "; allocated guest access cleared"
            if result["success"] else "; unresolved door access requires review"
        ),
        reservation_id, unresolved_doors=result.get("unresolved_doors", [])
    )


def _automatic_removal_preflight(door, name, pin):
    """Read-only preflight before automatic cleanup.

    Unreachable or unreadable locks may be retried because no command
    has been sent. Unexpected identity/PIN ownership requires review.
    """
    entity = door["entity_id"]
    expected_id = door["schlage_code_id"]
    if not entity or door["enabled"] != 1:
        return "review"
    try:
        locks.require_available_lock(entity)
        codes = locks._read_codes(entity)
    except locks.LockServiceError:
        return "retry"

    if any(not locks._is_pin(code["code"]) for code in codes):
        return "review"
    try:
        code = locks._find_code(codes, name)
    except locks.LockServiceError:
        return "review"
    matching_pin = [entry for entry in codes if locks._same_pin(entry["code"], pin)]
    matching_id = [entry for entry in codes if entry["id"] == expected_id]
    if code is None and not matching_id and not matching_pin:
        return "absent"
    if (
        door["programming_status"] != "Programmed"
        or door["pin_verified"] != 1
        or not expected_id or code is None or code["id"] != expected_id
        or len(matching_pin) != 1 or not locks._same_pin(code["code"], pin)
        or matching_pin[0]["id"] != expected_id
    ):
        # Never automatically delete a changed or uncertain code.
        return "review"
    return "owned"


def remove_guest_access(reservation_id, disposition="Pending", *, automatic=False):
    """Clear guest access safely, including after an earlier failure.

    'Pending': remove access and allow reservation editing/reprogramming.
    'Cancelled': remove access and cancel the booking.
    'Completed': remove access after the saved checkout time.
    Removal is intentionally available even when programming is disabled.
    """
    if disposition not in ("Pending", "Cancelled", "Completed"):
        raise ValueError("Invalid guest access removal action")
    if automatic and disposition != "Completed":
        raise ValueError("Automatic cleanup is limited to checkout")

    with _OPERATION_LOCK:
        plan = db.get_access_plan("guest", reservation_id)
        if disposition == "Completed":
            _, end = _window(plan, require_unexpired=False)
            if end > datetime.now(timezone.utc):
                raise ValueError("Checkout has not occurred; use an explicit early removal")

        db.begin_guest_access_removal(reservation_id)
        pin = db.get_guest_access_pin(reservation_id)
        name = locks.guest_code_name(reservation_id)
        unresolved = []
        retryable = []

        # Continue removing other verified codes even if one door is
        # unavailable. Unknown ownership never authorizes a deletion.
        for door in plan["doors"]:
            door_id = door["door_id"]
            entity = door["entity_id"]
            expected_id = door["schlage_code_id"]
            op = None

            try:
                if not entity:
                    raise ValueError("Assigned lock not configured")

                if automatic:
                    preflight = _automatic_removal_preflight(door, name, pin)
                    if preflight == "retry":
                        # No command or operation claim was made. A later
                        # pass may repeat the read-only preflight.
                        retryable.append(door_id)
                        unresolved.append(door_id)
                        continue
                    if preflight == "review":
                        unresolved.append(door_id)
                        continue
                    if preflight == "absent":
                        db.reconcile_guest_door_absent(reservation_id, door_id)
                        continue
                    # Only the previously verified, unchanged code may
                    # reach the existing guarded deletion path.

                # A verified code, or Uncertain with a verified saved ID,
                # may be removed. All other cases are read-only checks.
                if door["programming_status"] in ("Programmed", "Uncertain") and expected_id:
                    op = db.begin_lock_operation(
                        "guest", reservation_id, door_id, "remove"
                    )
                    result = locks.remove_lock_code(entity, name, expected_id)
                    if result["success"] and _verify_absence(entity, name, pin, expected_id):
                        db.finish_lock_operation(
                            "guest", reservation_id, door_id, op["operation_id"], "Removed"
                        )
                        continue
                    _finish_uncertain(reservation_id, door_id, op["operation_id"])
                    op = None
                    unresolved.append(door_id)
                    continue

                if _verify_absence(entity, name, pin, expected_id):
                    db.reconcile_guest_door_absent(reservation_id, door_id)
                    continue

                unresolved.append(door_id)

            except Exception:
                if op is not None:
                    try:
                        _finish_uncertain(reservation_id, door_id, op["operation_id"])
                    except Exception:
                        pass
                unresolved.append(door_id)

        if unresolved:
            _mark_review(reservation_id)
            return _result(
                False, "Review",
                (
                    "Required locks could not be read; eligible for a controlled retry"
                    if automatic and set(retryable) == set(unresolved)
                    else "Some assigned locks need manual review"
                ),
                reservation_id, unresolved_doors=unresolved,
                retryable_doors=retryable
            )

        try:
            db.finish_guest_access_removal(reservation_id, disposition)
        except Exception:
            _mark_review(reservation_id)
            return _result(False, "Review",
                           "Lock clearance could not be finalized", reservation_id)
        return _result(True, disposition, "Guest PIN absence verified on all assigned locks",
                       reservation_id, unresolved_doors=[])


def reveal_guest_pin(reservation_id):
    """Internal authenticated reveal: only an entirely verified, unexpired PIN."""
    if not GUEST_LIVE_PROGRAMMING_ENABLED:
        raise ValueError("Guest PIN issuance is disabled pending pilot verification")
    with _OPERATION_LOCK:
        plan = db.get_access_plan("guest", reservation_id)
        window = _window(plan)
        # Do not reveal a PIN while preparation, review or removal is active.
        pin = db.get_guest_access_pin(reservation_id, for_display=True)
        name = locks.guest_code_name(reservation_id)
        try:
            verified = all(
                _verify_programmed(door, name, pin, window)
                for door in plan["doors"]
            )
        except locks.LockServiceError:
            # Transient communication failures must not issue a PIN.
            raise ValueError("Unable to reverify guest access; try again") from None

        if not verified:
            _mark_review(reservation_id)
            raise ValueError("Guest lock verification failed; review required")
        if window[1] <= datetime.now(timezone.utc):
            raise ValueError("The reservation has already ended")
        return pin
