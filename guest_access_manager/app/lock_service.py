import os
import re
import json
import time

from urllib.request import Request, urlopen


HA_API = "http://supervisor/core/api"

REQUEST_TIMEOUT = 30
VERIFY_ATTEMPTS = 5
VERIFY_DELAY = 2


class LockServiceError(RuntimeError):
    pass


def validate_entity_id(entity_id):
    if not isinstance(entity_id, str):
        raise LockServiceError("Invalid lock entity")

    if not re.fullmatch(
        r"lock\.[a-z0-9_]+",
        entity_id
    ):
        raise LockServiceError("Invalid lock entity")

    return entity_id


def validate_code_name(name):
    if not isinstance(name, str):
        raise LockServiceError("Invalid access code name")

    if not re.fullmatch(
        r"GAM-[GM]-[0-9]{6,}",
        name
    ):
        raise LockServiceError(
            "Only Guest Access Manager codes are permitted"
        )

    return name


def guest_code_name(reservation_id):
    return f"GAM-G-{int(reservation_id):06d}"


def management_code_name(code_id):
    return f"GAM-M-{int(code_id):06d}"


def ha_request(path, payload=None):
    token = os.environ.get("SUPERVISOR_TOKEN", "")

    if not token:
        raise LockServiceError(
            "Home Assistant API token unavailable"
        )

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }

    data = None
    method = "GET"

    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        method = "POST"

    request = Request(
        HA_API + path,
        data=data,
        headers=headers,
        method=method
    )

    try:
        with urlopen(
            request,
            timeout=REQUEST_TIMEOUT
        ) as response:
            return json.load(response)

    except Exception as error:
        raise LockServiceError(
            "Home Assistant request failed: "
            + type(error).__name__
        ) from None


def get_lock_state(entity_id):
    validate_entity_id(entity_id)

    result = ha_request(
        "/states/" + entity_id
    )

    if not isinstance(result, dict):
        raise LockServiceError(
            "Invalid lock state response"
        )

    if result.get("entity_id") != entity_id:
        raise LockServiceError(
            "Unexpected lock entity response"
        )

    return result.get("state", "unknown")


def require_available_lock(entity_id):
    state = get_lock_state(entity_id)

    if state not in ("locked", "unlocked"):
        raise LockServiceError(
            "Lock is not available"
        )

    return state


def get_lock_codes(entity_id):
    validate_entity_id(entity_id)

    result = ha_request(
        "/services/schlage/get_codes?return_response",
        {
            "entity_id": entity_id
        }
    )

    if not isinstance(result, dict):
        raise LockServiceError(
            "Invalid Schlage response"
        )

    service_data = result.get("service_response")

    if not isinstance(service_data, dict):
        raise LockServiceError(
            "Schlage code response missing"
        )

    if entity_id not in service_data:
        raise LockServiceError(
            "Requested lock missing from response"
        )

    lock_data = service_data[entity_id]

    if not isinstance(lock_data, dict):
        raise LockServiceError(
            "Invalid lock code listing"
        )

    codes = []

    for code_id, details in lock_data.items():
        if not isinstance(details, dict):
            raise LockServiceError(
                "Invalid access code record"
            )

        name = details.get("name")

        if not isinstance(name, str):
            raise LockServiceError(
                "Access code name missing"
            )

        codes.append({
            "id": str(code_id),
            "name": name
        })

    return codes


def find_lock_code(entity_id, name):
    validate_code_name(name)

    matches = [
        code
        for code in get_lock_codes(entity_id)
        if code["name"] == name
    ]

    if len(matches) > 1:
        raise LockServiceError(
            "Multiple matching access codes found"
        )

    return matches[0] if matches else None


def wait_for_code(entity_id, name, present):
    for attempt in range(VERIFY_ATTEMPTS):
        code = find_lock_code(entity_id, name)

        if present and code is not None:
            return code

        if not present and code is None:
            return None

        if attempt < VERIFY_ATTEMPTS - 1:
            time.sleep(VERIFY_DELAY)

    raise LockServiceError(
        "Access code verification timed out"
    )


def program_lock_code(entity_id, name, pin):
    validate_entity_id(entity_id)
    validate_code_name(name)

    if not isinstance(pin, str):
        raise LockServiceError("Invalid PIN")

    if not re.fullmatch(r"[0-9]{4}", pin):
        raise LockServiceError(
            "PIN must contain four digits"
        )

    require_available_lock(entity_id)

    existing = find_lock_code(entity_id, name)

    if existing is not None:
        return {
            "success": False,
            "status": "AlreadyPresent",
            "code_id": existing["id"],
            "name": name,
            "pin_verified": False
        }

    ha_request(
        "/services/schlage/add_code",
        {
            "entity_id": entity_id,
            "name": name,
            "code": pin,
            "notify_on_use": False
        }
    )

    verified = wait_for_code(
        entity_id,
        name,
        present=True
    )

    return {
        "success": True,
        "status": "Programmed",
        "code_id": verified["id"],
        "name": name,
        "pin_verified": False
    }


def remove_lock_code(
    entity_id,
    name,
    expected_code_id
):
    validate_entity_id(entity_id)
    validate_code_name(name)

    require_available_lock(entity_id)

    existing = find_lock_code(entity_id, name)

    if existing is None:
        return {
            "success": True,
            "status": "AlreadyRemoved",
            "name": name
        }

    if not expected_code_id:
        raise LockServiceError(
            "Stored access code ID is required"
        )

    if existing["id"] != str(expected_code_id):
        raise LockServiceError(
            "Access code ID does not match"
        )

    ha_request(
        "/services/schlage/delete_code",
        {
            "entity_id": entity_id,
            "name": name
        }
    )

    wait_for_code(
        entity_id,
        name,
        present=False
    )

    return {
        "success": True,
        "status": "Removed",
        "name": name
    }
