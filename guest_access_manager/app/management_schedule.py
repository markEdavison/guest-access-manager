"""Read-only recurring management access planner.

A Schlage temporary code carries a single native time window. Convert a
saved recurring policy into bounded UTC intervals, retaining property-local
display times. There are deliberately no PIN reads, lock commands, policy
activation writes, or recurring scheduler side effects in this module.
"""
from datetime import date, datetime, time, timedelta, timezone

import database as db
from access_service import _local_datetime, _property_zone, PROPERTY_TIMEZONE

MAX_CONTINUOUS_DAYS = 7
PREVIEW_WINDOWS = 5
LOOKAHEAD_DAYS = 42


def _policy_values(policy):
    try:
        days = set(policy["allowed_days"].split(","))
        if not days or not days.issubset(set("1234567")):
            raise ValueError
        effective = date.fromisoformat(policy["effective_date"])
        expiration = (
            date.fromisoformat(policy["expiration_date"])
            if policy["expiration_date"] else None
        )
        if expiration is not None and expiration < effective:
            raise ValueError
        all_day = policy["all_day"]
        if all_day not in (0, 1):
            raise ValueError
        if all_day:
            opening, closing = time.min, time.min
        else:
            opening = time.fromisoformat(policy["start_time"])
            closing = time.fromisoformat(policy["end_time"])
            if any(
                value.tzinfo is not None or value.second or value.microsecond
                for value in (opening, closing)
            ) or opening >= closing:
                raise ValueError
        return days, effective, expiration, bool(all_day), opening, closing
    except (KeyError, AttributeError, TypeError, ValueError):
        raise ValueError("Management access policy needs review") from None


def management_windows(policy, now=None, count=PREVIEW_WINDOWS):
    """Return the current/future native windows and dates needing review.

    Weekdays and hours are property-local. Expiration is inclusive.
    Adjacent full days are merged; continuous seven-day schedules use
    stable seven-day intervals anchored to the policy's effective date.
    Ambiguous/nonexistent daylight-saving boundaries are omitted and
    explicitly flagged, rather than widening the authorized hours.
    """
    if type(count) is not int or not 1 <= count <= PREVIEW_WINDOWS:
        raise ValueError("Invalid preview window count")
    tz = _property_zone()
    if now is None:
        now = datetime.now(timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("Current time must be timezone-aware")
    now = now.astimezone(timezone.utc)
    today = now.astimezone(tz).date()
    days, effective, expiration, all_day, opening, closing = _policy_values(policy)
    if expiration is not None and expiration < today:
        return {"windows": [], "review_dates": []}

    def allowed(day):
        return (
            day >= effective
            and (expiration is None or day <= expiration)
            and str(day.isoweekday()) in days
        )

    try:
        # Stable anchors are important: recomputing the preview tomorrow
        # must not move the start/end of a window already on a lock.
        if all_day and len(days) == 7:
            elapsed = max(0, (today - effective).days)
            first = effective + timedelta(
                days=(elapsed // MAX_CONTINUOUS_DAYS) * MAX_CONTINUOUS_DAYS
            )
        elif all_day:
            first = max(
                effective,
                date.fromordinal(max(1, today.toordinal() - MAX_CONTINUOUS_DAYS + 1))
            )
        else:
            first = max(effective, today)

        scan_until = first + timedelta(days=LOOKAHEAD_DAYS)
        if expiration is not None:
            scan_until = min(scan_until, expiration)

        windows = []
        review_dates = []
        day = first
        while day <= scan_until and len(windows) < count:
            if not allowed(day):
                day += timedelta(days=1)
                continue
            last = day
            if all_day:
                while (last - day).days + 1 < MAX_CONTINUOUS_DAYS:
                    following = last + timedelta(days=1)
                    if not allowed(following):
                        break
                    last = following
                start_local = datetime.combine(day, time.min)
                end_local = datetime.combine(last + timedelta(days=1), time.min)
            else:
                start_local = datetime.combine(day, opening)
                end_local = datetime.combine(day, closing)
            day = last + timedelta(days=1)

            try:
                # The same strict local-time parser is used by guest and
                # management pilot programming.
                start = _local_datetime(start_local.isoformat(), tz)
                end = _local_datetime(end_local.isoformat(), tz)
                if end <= start:
                    raise ValueError("Invalid local time window")
            except ValueError:
                review_dates.append(start_local.date().isoformat())
                continue

            if end <= now:
                continue
            windows.append({
                "start": start.astimezone(tz).isoformat(),
                "end": end.astimezone(tz).isoformat(),
                "state": "Current window" if start <= now else "Upcoming",
            })
        return {"windows": windows, "review_dates": review_dates}
    except OverflowError:
        raise ValueError("Management access date is outside the supported range") from None


def get_management_schedule(code_id, now=None):
    """Read a saved management policy and return safe dashboard fields."""
    if type(code_id) is not int or code_id < 1:
        raise ValueError("Invalid management code ID")
    plan = db.get_access_plan("management", code_id)
    result = management_windows(plan, now=now)
    doors = [
        {
            "door_id": door["door_id"],
            "enabled": door["enabled"] == 1,
            "configured": bool(door["entity_id"]),
            "programming_status": door["programming_status"],
            "verified": bool(
                door["programming_status"] == "Programmed"
                and door["pin_verified"] == 1
                and door["schlage_code_id"]
            ),
        }
        for door in plan["doors"]
    ]
    unavailable = [
        door["door_id"] for door in doors
        if not door["configured"] or not door["enabled"]
    ]
    # A reserved TEST record can be used in the A101 pilot, not recurring
    # operations. Existing or uncertain access needs review before activation.
    pilot_only = plan["code_name"].strip().upper().startswith("TEST ")
    review = any(
        door["programming_status"] not in ("Pending", "Removed")
        for door in doors
    )
    ready = (
        not pilot_only
        and plan["status"] == "Pending" and not plan["enabled"]
        and plan["has_pin"] and bool(doors) and not unavailable and not review
        and bool(result["windows"]) and not result["review_dates"]
    )
    if plan["status"] == "Revoked":
        result["windows"] = []
        result["review_dates"] = []
        readiness = "Revoked — no recurring access"
    elif pilot_only:
        readiness = "A101 pilot record — use the timed test controls"
    elif review:
        readiness = "Existing or uncertain access requires review"
    elif not plan["has_pin"]:
        readiness = "No saved management PIN"
    elif unavailable:
        readiness = "One or more assigned locks are not enabled or configured"
    elif result["review_dates"]:
        readiness = "Some schedule boundaries require daylight-saving time review"
    elif not result["windows"]:
        readiness = "No remaining authorized access windows"
    elif ready:
        readiness = "Configuration ready for testing — not programmed"
    else:
        readiness = "Review the saved management policy"

    return {
        "code_id": code_id,
        "name": plan["code_name"],
        "status": plan["status"],
        "enabled": bool(plan["enabled"]),
        "timezone": PROPERTY_TIMEZONE,
        "allowed_days": plan["allowed_days"].split(","),
        "all_day": bool(plan["all_day"]),
        "start_time": plan["start_time"],
        "end_time": plan["end_time"],
        "effective_date": plan["effective_date"],
        "expiration_date": plan["expiration_date"],
        "door_count": len(doors),
        "enabled_door_count": len(doors) - len(unavailable),
        "doors": doors,
        "unavailable_doors": unavailable,
        "configuration_ready": ready,
        "readiness": readiness,
        "preview_only": True,
        "max_continuous_days": MAX_CONTINUOUS_DAYS,
        **result,
    }
