"""Schlage access-code operations through Home Assistant Supervisor.

Internal service module: no HTTP routes, no scheduler, and no operations
run on import. Never expose the private code-list response to the UI.
"""

import hmac
import json
import os
import re
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from urllib.request import (
    Request, build_opener, HTTPRedirectHandler
)

API_BASE = "http://supervisor/core/api/"
REQUEST_TIMEOUT = 20
VERIFY_ATTEMPTS = 5
VERIFY_DELAY = 2
PROPERTY_TIMEZONE = "America/Chicago"


class LockServiceError(RuntimeError):
    """An error with a message safe to display; contains no PIN or token."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward the Supervisor credential to another destination.
        return None


def validate_entity_id(entity_id):
    if not isinstance(entity_id, str) or not re.fullmatch(
        r"lock\.[a-z0-9_]+", entity_id
    ):
        raise LockServiceError("Invalid lock entity")
    return entity_id


def validate_code_name(name):
    if not isinstance(name, str) or not re.fullmatch(
        r"GAM-[GM]-[0-9]{6,}", name
    ):
        raise LockServiceError("Invalid managed access code name")
    return name


def guest_code_name(reservation_id):
    if type(reservation_id) is not int or reservation_id < 1:
        raise LockServiceError("Invalid reservation ID")
    return f"GAM-G-{reservation_id:06d}"


def management_code_name(code_id):
    if type(code_id) is not int or code_id < 1:
        raise LockServiceError("Invalid management code ID")
    return f"GAM-M-{code_id:06d}"


def ha_request(path, data=None):
    """Use only known lock-service routes and never include raw API errors."""
    if path not in (
        "services/schlage/get_codes?return_response",
        "services/schlage/add_code",
        "services/schlage/delete_code"
    ) and not re.fullmatch(r"states/lock\.[a-z0-9_]+", path):
        raise LockServiceError("Unsupported lock API path")
    token = os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        raise LockServiceError("Home Assistant API token unavailable")

    headers = {"Authorization": f"Bearer {token}"}
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = Request(
        API_BASE + path, data=body, headers=headers,
        method="POST" if data is not None else "GET"
    )
    try:
        with build_opener(_NoRedirect()).open(
            request, timeout=REQUEST_TIMEOUT
        ) as response:
            return json.load(response)
    except Exception:
        # HA and library errors may contain access-code values.
        raise LockServiceError("Home Assistant lock request failed") from None


def get_lock_state(entity_id):
    validate_entity_id(entity_id)
    response = ha_request("states/" + entity_id)
    if not isinstance(response, dict) or response.get("entity_id") != entity_id:
        raise LockServiceError("Unexpected lock state response")
    return response.get("state")


def require_available_lock(entity_id):
    if get_lock_state(entity_id) not in ("locked", "unlocked"):
        raise LockServiceError("Lock is unavailable")


def _read_codes(entity_id):
    """Private: results contain PINs. Do not serialize, log or expose them."""
    validate_entity_id(entity_id)
    response = ha_request(
        "services/schlage/get_codes?return_response",
        {"entity_id": entity_id}
    )
    if not isinstance(response, dict):
        raise LockServiceError("Invalid code-list response")
    service_response = response.get("service_response")
    if not isinstance(service_response, dict):
        raise LockServiceError("Missing code-list response")
    entries = service_response.get(entity_id)
    if not isinstance(entries, dict):
        # A missing lock key must not be interpreted as an empty lock.
        raise LockServiceError("Missing targeted lock code list")

    codes = []
    for code_id, details in entries.items():
        if (
            not isinstance(code_id, str) or not code_id
            or not isinstance(details, dict)
            or not isinstance(details.get("name"), str)
            or (
                "access_code_id" in details
                and details["access_code_id"] != code_id
            )
        ):
            raise LockServiceError("Unexpected lock code details")
        codes.append({
            "id": code_id,
            "name": details["name"],
            "code": details.get("code"),
            "schedule": details.get("schedule"),
            "schedule_present": "schedule" in details,
            "disabled": details.get("disabled", False)
        })
    return codes


def get_lock_codes(entity_id):
    """List names and IDs only. This is the safe dashboard interface."""
    return [
        {"id": entry["id"], "name": entry["name"]}
        for entry in _read_codes(entity_id)
    ]


def _find_code(codes, name):
    matches = [
        entry for entry in codes
        if entry["name"].casefold() == name.casefold()
    ]
    if len(matches) > 1:
        raise LockServiceError("Multiple matching access code names")
    return matches[0] if matches else None


def find_lock_code(entity_id, code_name):
    validate_code_name(code_name)
    code = _find_code(get_lock_codes(entity_id), code_name)
    return code


def _is_pin(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9]{4,8}", value))


def _same_pin(actual, expected):
    return _is_pin(actual) and hmac.compare_digest(actual, expected)


def _utc_datetime(value):
    try:
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(value)
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError
        return dt.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        raise LockServiceError("Access times require valid timezone-aware dates") from None


def _make_window(start_datetime, end_datetime, allow_permanent):
    if start_datetime is None and end_datetime is None:
        if allow_permanent is not True:
            raise LockServiceError("A scheduled access window is required")
        return None
    if start_datetime is None or end_datetime is None:
        raise LockServiceError("Both access times are required")

    start = _utc_datetime(start_datetime)
    end = _utc_datetime(end_datetime)
    if start >= end or end <= datetime.now(timezone.utc):
        raise LockServiceError("Invalid or expired access window")
    if start.microsecond or end.microsecond:
        raise LockServiceError("Use whole-second access times")
    return (start, end)


def _returned_schedule_utc(value):
    """Normalize an offset-aware or property-local Schlage readback time.

    On the A101 pilot, Home Assistant returned the time without a UTC
    offset, in America/Chicago. This fallback applies only to readback,
    never to requested access times. Reject ambiguous or nonexistent DST
    times rather than guessing which instant the lock means.
    """
    try:
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(value)
        if dt.tzinfo is not None and dt.utcoffset() is not None:
            return dt.astimezone(timezone.utc)
        zone = ZoneInfo(PROPERTY_TIMEZONE)
        candidates = set()
        for fold in (0, 1):
            local = dt.replace(tzinfo=zone, fold=fold)
            utc = local.astimezone(timezone.utc)
            if utc.astimezone(zone).replace(tzinfo=None) == dt:
                candidates.add(utc)
        if len(candidates) != 1:
            raise ValueError("Ambiguous or nonexistent local time")
        return candidates.pop()
    except (ValueError, TypeError, OverflowError, ZoneInfoNotFoundError):
        raise LockServiceError("Returned access time could not be verified") from None


def _schedule_matches(code, window):
    if not code["schedule_present"]:
        return False
    schedule = code["schedule"]
    if window is None:
        return schedule is None
    if not isinstance(schedule, dict) or schedule.get("type") != "temporary":
        return False
    try:
        actual = (
            _returned_schedule_utc(schedule.get("start_datetime")),
            _returned_schedule_utc(schedule.get("end_datetime"))
        )
        return actual == window
    except LockServiceError:
        return False


def _schedule_diagnostic(code, window):
    """Diagnostic metadata only; no PINs, code names, IDs or raw responses."""
    schedule = code.get("schedule")
    result = {
        "requested_start": window[0].isoformat() if window else None,
        "requested_end": window[1].isoformat() if window else None,
        "returned_schedule_present": code["schedule_present"],
        "returned_schedule_kind": type(schedule).__name__,
        "naive_readback_timezone": PROPERTY_TIMEZONE,
        "schedule_matches": _schedule_matches(code, window),
        "disabled_flag_type": type(code["disabled"]).__name__,
        "disabled_flag": code["disabled"] if type(code["disabled"]) is bool
            else ("0" if type(code["disabled"]) is int and code["disabled"] == 0
                  else "1" if type(code["disabled"]) is int and code["disabled"] == 1
                  else "unexpected")
    }
    if isinstance(schedule, dict):
        for field in ("type", "schedule_type"):
            value = schedule.get(field)
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z_-]{1,64}", value):
                result["returned_" + field] = value
            elif field in schedule:
                result["returned_" + field] = "not recognized"
        # Schlage versions may return different time-field names. Record
        # recognized fields and their ISO timestamps without raw values.
        allowed_fields = (
            "type", "schedule_type", "start_datetime", "end_datetime",
            "start_time", "end_time", "startDateTime", "endDateTime",
            "start", "end", "start_date", "end_date", "days_of_week", "windows"
        )
        result["returned_fields"] = [
            field for field in allowed_fields if field in schedule
        ]
        result["unrecognized_field_count"] = sum(
            field not in allowed_fields for field in schedule
        )
        for field in (
            "start_datetime", "end_datetime", "start_time", "end_time",
            "startDateTime", "endDateTime", "start", "end",
            "start_date", "end_date"
        ):
            if field not in schedule:
                continue
            value = schedule[field]
            if isinstance(value, str) and re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
                r"(?::[0-9]{2}(?:\.[0-9]{1,6})?)?(?:Z|[+-][0-9]{2}:[0-9]{2})?",
                value
            ):
                try:
                    value = datetime.fromisoformat(value).isoformat()
                except ValueError:
                    value = "invalid datetime"
            elif isinstance(value, str) and re.fullmatch(
                r"(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{2}:[0-9]{2}(?::[0-9]{2})?)",
                value
            ):
                # Date-only or time-only fields are useful diagnostics too.
                pass
            else:
                value = "not an ISO datetime"
            result["returned_" + field] = value
    return result


def _result(success, status, message, code_id=None,
            pin_verified=False, schedule_verified=False, command_sent=False):
    # A result may be displayed in the UI; never add a PIN or raw response.
    return {
        "success": success,
        "status": status,
        "message": message,
        "code_id": code_id,
        "pin_verified": pin_verified,
        "schedule_verified": schedule_verified,
        "command_sent": command_sent
    }


def program_lock_code(
    entity_id, code_name, pin, start_datetime=None, end_datetime=None,
    *, allow_permanent=False, notify_on_use=False
):
    """Add a fresh managed code, then verify PIN, ID and access window.

    The caller must persist a pending operation before calling this
    function. Never automatically overwrite or adopt an existing code.
    """
    validate_entity_id(entity_id)
    validate_code_name(code_name)
    if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{4}", pin):
        raise LockServiceError("PIN must contain exactly four digits")
    if type(notify_on_use) is not bool:
        raise LockServiceError("Invalid notification setting")
    window = _make_window(start_datetime, end_datetime, allow_permanent)

    try:
        require_available_lock(entity_id)
        existing = _read_codes(entity_id)
        if _find_code(existing, code_name) is not None:
            return _result(False, "AlreadyPresent",
                           "Managed code name already exists; review required")

        # No guessing when a response omits or masks any existing PIN.
        if any(not _is_pin(code["code"]) for code in existing):
            return _result(False, "Rejected",
                           "Unable to check existing PINs for conflicts")
        if any(_same_pin(code["code"], pin) for code in existing):
            return _result(False, "Rejected",
                           "PIN is already present on this lock")
    except LockServiceError:
        return _result(False, "Rejected", "Lock preflight could not be verified")

    data = {
        "entity_id": entity_id,
        "name": code_name,
        "code": pin,
        "notify_on_use": notify_on_use
    }
    if window is not None:
        data["start_datetime"] = window[0].isoformat()
        data["end_datetime"] = window[1].isoformat()

    # Send only once. A lost response does not establish that the add failed.
    try:
        ha_request("services/schlage/add_code", data)
    except LockServiceError:
        pass

    owned_candidate = None
    schedule_diagnostic = None
    for attempt in range(VERIFY_ATTEMPTS):
        try:
            code = _find_code(_read_codes(entity_id), code_name)
            if code and _same_pin(code["code"], pin):
                if code["id"] in {entry["id"] for entry in existing}:
                    return _result(False, "Uncertain",
                                   "Unexpected existing code ID; review required",
                                   command_sent=True)
                if code["disabled"] is False and _schedule_matches(code, window):
                    return _result(
                        True, "Programmed",
                        "PIN and access window verified through Home Assistant",
                        code["id"], True, True, True
                    )
                # Newly observed matching name and PIN, but not a valid
                # schedule. Remember the candidate for guarded cleanup.
                owned_candidate = code["id"]
                schedule_diagnostic = _schedule_diagnostic(code, window)
        except LockServiceError:
            pass
        if attempt < VERIFY_ATTEMPTS - 1:
            time.sleep(VERIFY_DELAY)

    if owned_candidate:
        if schedule_diagnostic is not None:
            print(
                "GAM schedule diagnostic: " + json.dumps(schedule_diagnostic),
                flush=True
            )
        # Do not leave a known incorrectly scheduled code on the lock.
        # Removal rechecks its ID and name; no unrelated code is deleted.
        cleanup = remove_lock_code(entity_id, code_name, owned_candidate)
        if cleanup["success"]:
            return _result(False, "Rejected",
                           "Access window did not verify; new code removed",
                           command_sent=True)
        return _result(False, "Uncertain",
                       "Access window unverified; immediate lock review required",
                       code_id=owned_candidate, command_sent=True)

    return _result(False, "Uncertain",
                   "New code could not be verified; do not issue the PIN",
                   command_sent=True)


def remove_lock_code(entity_id, code_name, expected_code_id):
    """Delete only a code whose saved ID and name both match."""
    validate_entity_id(entity_id)
    validate_code_name(code_name)
    if not isinstance(expected_code_id, str) or not expected_code_id.strip():
        raise LockServiceError("A verified Schlage code ID is required")

    def inspect():
        codes = _read_codes(entity_id)
        code = _find_code(codes, code_name)
        id_matches = [entry for entry in codes if entry["id"] == expected_code_id]
        if code is None and not id_matches:
            return "absent"
        if code is None or code["id"] != expected_code_id:
            return "conflict"
        return "present"

    try:
        require_available_lock(entity_id)
        state = inspect()
        if state == "absent":
            return _result(True, "AlreadyRemoved", "Owned code is absent")
        if state != "present":
            return _result(False, "Rejected", "Code ID or name does not match")
    except LockServiceError:
        return _result(False, "Rejected", "Code ownership could not be verified")

    # Schlage's delete action accepts a case-insensitive name, not an ID.
    # Verify ownership immediately before deleting by that name.
    try:
        ha_request(
            "services/schlage/delete_code",
            {"entity_id": entity_id, "name": code_name}
        )
    except LockServiceError:
        pass

    for attempt in range(VERIFY_ATTEMPTS):
        try:
            if inspect() == "absent":
                return _result(True, "Removed", "Owned code absence verified",
                               code_id=expected_code_id, command_sent=True)
        except LockServiceError:
            pass
        if attempt < VERIFY_ATTEMPTS - 1:
            time.sleep(VERIFY_DELAY)

    return _result(False, "Uncertain",
                   "Code removal could not be verified; review required",
                   code_id=expected_code_id, command_sent=True)
