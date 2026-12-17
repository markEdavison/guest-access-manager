"""Persisted management-code lifecycle, using bounded native Schlage windows.

No scheduler, HTTP mutations, or lock commands run at import/startup.
Activation/renewal are gated until physical acceptance testing. Existing
managed access can be cleared even with activation disabled.
"""
import json
from datetime import datetime, timezone

import database as db
import lock_service as locks
from access_service import _OPERATION_LOCK
from guest_service import _verify_absence, _verify_programmed
from management_schedule import management_windows

MANAGEMENT_LIVE_PROGRAMMING_ENABLED = False

_POLICY_FIELDS = (
    "code_name", "allowed_days", "all_day", "start_time", "end_time",
    "effective_date", "expiration_date", "status", "enabled", "has_pin"
)
_PHASES = ("Programming", "Scheduled", "Waiting", "Clearing", "Review",
           "Paused", "Expired", "Revoked")


def _event(conn, code_id, event):
    conn.execute("""
        INSERT INTO access_events (event_type, details)
        VALUES (?, ?)
    """, (event, json.dumps({"management_code_id": code_id})))


def _plan(conn, code_id):
    row = conn.execute("""
        SELECT id, code_name, allowed_days, all_day, start_time, end_time,
               effective_date, expiration_date, status, enabled,
               (pin IS NOT NULL AND pin != '') AS has_pin
        FROM management_codes WHERE id = ?
    """, (code_id,)).fetchone()
    if not row:
        raise ValueError("Management code not found")
    plan = dict(row)
    plan["doors"] = db._access_doors(conn, "management", code_id)
    return plan


def _same_plan(a, b):
    return (
        all(a[k] == b[k] for k in _POLICY_FIELDS)
        and a["doors"] == b["doors"]
    )


def _runtime(conn, code_id):
    row = conn.execute("""
        SELECT phase, window_start, window_end, message, updated_at
        FROM management_runtime WHERE code_id = ?
    """, (code_id,)).fetchone()
    return dict(row) if row else None


def _write_runtime(conn, code_id, phase, start, end, message):
    if phase not in _PHASES:
        raise ValueError("Invalid management phase")
    conn.execute("""
        INSERT INTO management_runtime
            (code_id, phase, window_start, window_end, message)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(code_id) DO UPDATE SET
            phase = excluded.phase, window_start = excluded.window_start,
            window_end = excluded.window_end, message = excluded.message,
            updated_at = CURRENT_TIMESTAMP
    """, (code_id, phase, start, end, message))
    _event(conn, code_id, "management_" + phase.lower())


def initialize_management_runtime():
    """Create tracking and mark interrupted commands for manual recovery."""
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS management_runtime (
                    code_id INTEGER PRIMARY KEY,
                    phase TEXT NOT NULL,
                    window_start TEXT,
                    window_end TEXT,
                    message TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(code_id) REFERENCES management_codes(id)
                        ON DELETE CASCADE
                )
            """)
            interrupted = conn.execute("""
                SELECT mr.code_id FROM management_runtime AS mr
                JOIN management_codes AS m ON m.id = mr.code_id
                WHERE mr.phase IN ('Programming', 'Clearing')
                   OR (
                       mr.phase = 'Scheduled'
                       AND (
                           m.status != 'Active' OR m.enabled != 1
                           OR mr.window_start IS NULL OR mr.window_end IS NULL
                           OR NOT EXISTS (
                               SELECT 1 FROM management_code_doors AS d
                               WHERE d.management_code_id = m.id
                           )
                           OR EXISTS (
                               SELECT 1 FROM management_code_doors AS d
                               WHERE d.management_code_id = m.id
                               AND (d.programming_status != 'Programmed'
                                    OR d.schlage_code_id IS NULL
                                    OR d.pin_verified != 1
                                    OR d.operation_id IS NOT NULL)
                           )
                       )
                   )
                   OR (
                       mr.phase = 'Waiting'
                       AND (m.status != 'Active' OR m.enabled != 1
                            OR EXISTS (
                                SELECT 1 FROM management_code_doors AS d
                                WHERE d.management_code_id = m.id
                                AND (d.programming_status != 'Pending'
                                     OR d.schlage_code_id IS NOT NULL
                                     OR d.operation_id IS NOT NULL)
                            ))
                   )
            """).fetchall()
            for row in interrupted:
                code_id = row["code_id"]
                state = _runtime(conn, code_id)
                conn.execute("""
                    UPDATE management_codes
                    SET enabled = 0, status = 'Review', updated_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND status != 'Revoked'
                """, (code_id,))
                _write_runtime(
                    conn, code_id, "Review", state["window_start"], state["window_end"],
                    "Interrupted or inconsistent management access; verify locks before retrying"
                )
    finally:
        conn.close()


def get_management_runtime(code_id):
    """Return persisted state without any PIN or vendor code ID."""
    conn = db.get_connection()
    try:
        state = _runtime(conn, code_id)
        parent = conn.execute(
            "SELECT status FROM management_codes WHERE id = ?", (code_id,)
        ).fetchone()
        if parent is None:
            raise ValueError("Management code not found")
    finally:
        conn.close()
    if parent["status"] == "Revoked":
        state = {
            "phase": "Revoked", "window_start": None, "window_end": None,
            "message": "Management code revoked", "updated_at": None,
        }
    if state is None:
        state = {
            "phase": "Not activated", "window_start": None,
            "window_end": None, "message": "Saved policy has not been activated",
            "updated_at": None,
        }
    return {
        **state,
        "live_programming_enabled": MANAGEMENT_LIVE_PROGRAMMING_ENABLED,
    }


def _result(ok, phase, message, **details):
    return {"success": ok, "phase": phase, "message": message, **details}


def _now():
    return datetime.now(timezone.utc)


def _assert_management(plan):
    if plan["code_name"].strip().upper().startswith("TEST "):
        raise ValueError("Use the A101 timed pilot for test codes")
    if not plan["has_pin"] or plan["status"] == "Revoked":
        raise ValueError("Management PIN unavailable")
    if not plan["doors"]:
        raise ValueError("No assigned management locks")


def _assert_clean_enabled(conn, plan):
    if any(
        not d["entity_id"] or d["enabled"] != 1
        or d["programming_status"] != "Pending"
        or d["schlage_code_id"] is not None
        for d in plan["doors"]
    ):
        raise ValueError("All assigned locks must be configured, enabled and clear")
    ids = [d["door_id"] for d in plan["doors"]]
    marks = ",".join("?" for _ in ids)
    # Do not program alongside another record's unresolved operation.
    unresolved = conn.execute(f"""
        SELECT 1 FROM reservation_doors
        WHERE door_id IN ({marks})
        AND (
            operation_id IS NOT NULL
            OR programming_status NOT IN ('Pending', 'Programmed', 'Removed')
            OR (programming_status = 'Pending' AND schlage_code_id IS NOT NULL)
            OR (programming_status = 'Programmed'
                AND (schlage_code_id IS NULL OR pin_verified != 1))
        )
        UNION ALL
        SELECT 1 FROM management_code_doors
        WHERE door_id IN ({marks})
        AND (operation_id IS NOT NULL
            OR programming_status NOT IN ('Pending', 'Programmed', 'Removed')
            OR (programming_status = 'Pending' AND schlage_code_id IS NOT NULL)
            OR (programming_status = 'Programmed'
                AND (schlage_code_id IS NULL OR pin_verified != 1)))
        LIMIT 1
    """, (*ids, *ids)).fetchone()
    if unresolved:
        raise ValueError("An assigned lock has unresolved access operations")


def _next_window(plan):
    upcoming = management_windows(plan, now=_now())
    if upcoming["review_dates"]:
        raise ValueError("Management schedule has a daylight-saving boundary requiring review")
    if not upcoming["windows"]:
        return None
    item = upcoming["windows"][0]
    return (
        datetime.fromisoformat(item["start"]).astimezone(timezone.utc),
        datetime.fromisoformat(item["end"]).astimezone(timezone.utc)
    )


def _freeze_program(code_id, plan, window, activating):
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            current = _plan(conn, code_id)
            if not _same_plan(current, plan):
                raise ValueError("Management policy or lock configuration changed")
            _assert_management(current)
            _assert_clean_enabled(conn, current)
            state = _runtime(conn, code_id)
            if activating:
                if current["status"] != "Pending" or current["enabled"]:
                    raise ValueError("Only inactive management codes can be activated")
                if state and state["phase"] not in ("Paused", "Expired"):
                    raise ValueError("Existing management access requires review")
            elif not (
                current["status"] == "Active" and current["enabled"] == 1
                and state and state["phase"] == "Waiting"
            ):
                raise ValueError("Management schedule is not waiting for its next window")
            conn.execute("""
                UPDATE management_codes SET status = 'Active', enabled = 1,
                    updated_at = CURRENT_TIMESTAMP WHERE id = ?
            """, (code_id,))
            _write_runtime(
                conn, code_id, "Programming",
                window[0].isoformat(), window[1].isoformat(),
                "Preparing the authorized native access window"
            )
    finally:
        conn.close()


def _mark_review(code_id, message, unknown_door=None):
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            state = _runtime(conn, code_id)
            if not state:
                raise ValueError("No tracked recurring management access")
            if unknown_door:
                conn.execute("""
                    UPDATE management_code_doors
                    SET programming_status = 'Uncertain',
                        last_error = 'Unexpected managed code; verification required'
                    WHERE management_code_id = ? AND door_id = ?
                      AND programming_status = 'Pending' AND operation_id IS NULL
                """, (code_id, unknown_door))
            conn.execute("""
                UPDATE management_codes SET status = 'Review', enabled = 0,
                    updated_at = CURRENT_TIMESTAMP WHERE id = ?
            """, (code_id,))
            _write_runtime(conn, code_id, "Review", state["window_start"],
                           state["window_end"], message)
    finally:
        conn.close()


def _return_unwritten(code_id, message):
    """Release only a demonstrably unwritten activation."""
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            state = _runtime(conn, code_id)
            if not state or state["phase"] != "Programming":
                raise ValueError("Programming claim is no longer current")
            unsafe = conn.execute("""
                SELECT 1 FROM management_code_doors
                WHERE management_code_id = ? AND (
                    programming_status != 'Pending' OR schlage_code_id IS NOT NULL
                    OR operation_id IS NOT NULL
                )
            """, (code_id,)).fetchone()
            if unsafe:
                raise ValueError("Physical access requires verification")
            conn.execute("""
                UPDATE management_codes SET status = 'Pending', enabled = 0,
                    updated_at = CURRENT_TIMESTAMP WHERE id = ?
            """, (code_id,))
            _write_runtime(conn, code_id, "Paused", None, None, message)
    finally:
        conn.close()


def _preflight(plan, name, pin):
    for door in plan["doors"]:
        entity = door["entity_id"]
        try:
            locks.require_available_lock(entity)
            codes = locks._read_codes(entity)
        except locks.LockServiceError:
            return "Unable to read required lock " + door["door_id"], None
        if any(c["name"].casefold() == name.casefold() for c in codes):
            return "Unexpected managed code on " + door["door_id"], door["door_id"]
        if any(not locks._is_pin(c["code"]) for c in codes):
            return "Unable to check existing PINs on " + door["door_id"], None
        if any(locks._same_pin(c["code"], pin) for c in codes):
            return "PIN conflicts with existing access on " + door["door_id"], None
    return None, None


def _abort_unwritten_claim(code_id, op):
    conn = db.get_connection()
    try:
        with conn:
            cursor = conn.execute("""
                UPDATE management_code_doors
                SET programming_status = 'Pending', operation_id = NULL,
                    pin_verified = 0, last_error = 'Preflight rejected; no command sent'
                WHERE management_code_id = ? AND door_id = ?
                    AND operation_id = ? AND programming_status = 'Programming'
                    AND schlage_code_id IS NULL
            """, (code_id, op["door_id"], op["operation_id"]))
            if cursor.rowcount != 1:
                raise ValueError("Unwritten claim could not be restored")
    finally:
        conn.close()


def _finish_operation(code_id, op, outcome, **fields):
    db.finish_lock_operation(
        "management", code_id, op["door_id"], op["operation_id"],
        outcome, **fields
    )


def _finish_schedule(code_id, window):
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            current = _plan(conn, code_id)
            state = _runtime(conn, code_id)
            if (
                not state or state["phase"] != "Programming"
                or state["window_start"] != window[0].isoformat()
                or state["window_end"] != window[1].isoformat()
                or current["status"] != "Active" or current["enabled"] != 1
                or not current["doors"] or not all(
                    d["enabled"] == 1 and d["entity_id"]
                    and d["programming_status"] == "Programmed"
                    and d["schlage_code_id"] and d["pin_verified"] == 1
                    for d in current["doors"]
                )
            ):
                raise ValueError("Every assigned lock must have verified programming")
            _write_runtime(conn, code_id, "Scheduled", state["window_start"],
                           state["window_end"], "All assigned native windows verified")
    finally:
        conn.close()


def _program_window(code_id, plan, window, activating):
    _freeze_program(code_id, plan, window, activating)
    try:
        name = locks.management_code_name(code_id)
        pin = db.get_management_code_pin(code_id)
        error, unexpected = _preflight(plan, name, pin)
    except Exception:
        try:
            _return_unwritten(code_id, "Preflight failed; no lock command sent")
            return _result(False, "Paused", "Management preflight failed")
        except Exception:
            _mark_review(code_id, "Management preflight needs review")
            return _result(False, "Review", "Management preflight needs review")
    if error:
        if unexpected:
            _mark_review(code_id, error, unexpected)
            return _result(False, "Review", error)
        _return_unwritten(code_id, error + "; no lock command sent")
        return _result(False, "Paused", error)

    for door in plan["doors"]:
        if _now() >= window[1]:
            return _rollback(code_id, "Access window ended before programming completed")
        op = None
        try:
            op = db.begin_lock_operation("management", code_id, door["door_id"], "program")
            claimed = db.get_operation_pin(
                "management", code_id, door["door_id"], op["operation_id"]
            )
            if claimed != pin:
                raise ValueError("Stored management PIN changed")
        except Exception:
            if op:
                try:
                    _abort_unwritten_claim(code_id, op)
                except Exception:
                    _mark_review(code_id, "Programming claim requires recovery")
                    return _result(False, "Review", "Programming claim requires recovery")
            return _rollback(code_id, "Unable to claim assigned lock")

        try:
            result = locks.program_lock_code(
                door["entity_id"], name, claimed, window[0], window[1],
                allow_permanent=False, notify_on_use=False
            )
        except Exception:
            try:
                _finish_operation(code_id, op, "Uncertain")
            except Exception:
                _mark_review(code_id, "A lock result could not be saved; verify locks")
                return _result(False, "Review", "A lock result could not be saved; verify locks")
            return _rollback(code_id, "Uncertain programming result")
        try:
            if (
                result["success"] and result["pin_verified"]
                and result["schedule_verified"] and result["code_id"]
            ):
                _finish_operation(
                    code_id, op, "Programmed",
                    schlage_code_id=result["code_id"], pin_verified=True
                )
                continue
            if result["status"] == "Rejected" and result["command_sent"] is False:
                _abort_unwritten_claim(code_id, op)
            else:
                _finish_operation(code_id, op, "Uncertain")
        except Exception:
            # No automatic adoption or repeat of a possibly delivered command.
            _mark_review(code_id, "A lock result could not be saved; verify locks")
            return _result(False, "Review", "A lock result could not be saved; verify locks")
        return _rollback(code_id, "Programming failed on " + door["door_id"])

    try:
        current = db.get_access_plan("management", code_id)
        if _now() >= window[1] or not all(
            _verify_programmed(door, name, pin, window) for door in current["doors"]
        ):
            return _rollback(code_id, "Final window verification failed")
        _finish_schedule(code_id, window)
    except Exception:
        return _rollback(code_id, "Unable to finish management window verification")
    return _result(True, "Scheduled", "All assigned native windows verified")


def _begin_clear(code_id):
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            plan = _plan(conn, code_id)
            _assert_management(plan)
            state = _runtime(conn, code_id)
            if not state or plan["status"] not in ("Active", "Review"):
                raise ValueError("No managed recurring access to clear")
            if conn.execute("""
                SELECT 1 FROM management_code_doors
                WHERE management_code_id = ? AND operation_id IS NOT NULL
            """, (code_id,)).fetchone():
                raise ValueError("Interrupted lock operation must be recovered first")
            _write_runtime(conn, code_id, "Clearing", state["window_start"],
                           state["window_end"], "Verifying removal on assigned locks")
            return plan
    finally:
        conn.close()


def _record_absent(code_id, door_id):
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            state = _runtime(conn, code_id)
            if not state or state["phase"] != "Clearing":
                raise ValueError("Management removal is not current")
            cursor = conn.execute("""
                UPDATE management_code_doors
                SET programming_status = 'Removed', pin_verified = 0,
                    removed_at = CURRENT_TIMESTAMP, last_error = NULL
                WHERE management_code_id = ? AND door_id = ?
                  AND operation_id IS NULL
                  AND programming_status IN ('Pending', 'Programmed', 'Removed', 'Uncertain')
            """, (code_id, door_id))
            if cursor.rowcount != 1:
                raise ValueError("Door removal evidence could not be stored")
    finally:
        conn.close()


def _inspect_removal(door, name, pin):
    """Read-only ownership check; no deletion of unknown names, IDs or PINs."""
    entity = door["entity_id"]
    if not entity:
        return "review"
    locks.require_available_lock(entity)
    codes = locks._read_codes(entity)
    if any(not locks._is_pin(c["code"]) for c in codes):
        return "review"
    code = locks._find_code(codes, name)
    expected_id = door["schlage_code_id"]
    pin_matches = [c for c in codes if locks._same_pin(c["code"], pin)]
    id_matches = [c for c in codes if expected_id and c["id"] == expected_id]
    if code is None and not pin_matches and not id_matches:
        return "absent"
    if (
        code is not None and expected_id and code["id"] == expected_id
        and door["programming_status"] in ("Programmed", "Uncertain")
        and len(pin_matches) == 1 and pin_matches[0]["id"] == expected_id
        and locks._same_pin(code["code"], pin)
    ):
        return "owned"
    return "review"


def _finish_clear(code_id, disposition):
    if disposition not in ("Waiting", "Paused", "Expired", "Revoked"):
        raise ValueError("Invalid management clearance disposition")
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            state = _runtime(conn, code_id)
            if not state or state["phase"] != "Clearing":
                raise ValueError("Management clearance is not current")
            doors = conn.execute("""
                SELECT programming_status, operation_id FROM management_code_doors
                WHERE management_code_id = ?
            """, (code_id,)).fetchall()
            if not doors or any(
                d["programming_status"] != "Removed" or d["operation_id"] is not None
                for d in doors
            ):
                raise ValueError("Every assigned lock must be verified clear")
            parent_status = (
                "Active" if disposition == "Waiting"
                else "Revoked" if disposition == "Revoked" else "Pending"
            )
            conn.execute("""
                UPDATE management_codes SET status = ?, enabled = ?,
                    pin = CASE WHEN ? = 'Revoked' THEN '' ELSE pin END,
                    pin_lookup = CASE WHEN ? = 'Revoked' THEN NULL ELSE pin_lookup END,
                    updated_at = CURRENT_TIMESTAMP WHERE id = ?
            """, (parent_status, int(disposition == "Waiting"),
                  disposition, disposition, code_id))
            conn.execute("""
                UPDATE management_code_doors
                SET programming_status = 'Pending', schlage_code_id = NULL,
                    pin_verified = 0, operation_id = NULL, last_error = NULL
                WHERE management_code_id = ?
            """, (code_id,))
            _write_runtime(conn, code_id, disposition, None, None,
                           "Management PIN absence verified on all assigned locks")
    finally:
        conn.close()


def _clear_window(code_id, disposition):
    plan = _begin_clear(code_id)
    try:
        pin = db.get_management_code_pin(code_id)
        name = locks.management_code_name(code_id)
    except Exception:
        _mark_review(code_id, "Unable to verify stored management PIN")
        return _result(False, "Review", "Unable to verify stored management PIN")
    unresolved = []
    for door in plan["doors"]:
        op = None
        try:
            inspection = _inspect_removal(door, name, pin)
            if inspection == "absent":
                _record_absent(code_id, door["door_id"])
                continue
            if inspection != "owned":
                unresolved.append(door["door_id"])
                continue
            op = db.begin_lock_operation("management", code_id, door["door_id"], "remove")
            result = locks.remove_lock_code(
                door["entity_id"], name, door["schlage_code_id"]
            )
            if result["success"] and _verify_absence(
                door["entity_id"], name, pin, door["schlage_code_id"]
            ):
                _finish_operation(code_id, op, "Removed")
                continue
            _finish_operation(code_id, op, "Uncertain")
            op = None
        except Exception:
            if op:
                try:
                    _finish_operation(code_id, op, "Uncertain")
                except Exception:
                    pass
        unresolved.append(door["door_id"])

    if unresolved:
        _mark_review(code_id, "Some management locks require manual verification")
        return _result(False, "Review", "Some management locks require manual verification",
                       unresolved_doors=unresolved)
    try:
        _finish_clear(code_id, disposition)
    except Exception:
        _mark_review(code_id, "Unable to finish management clearance")
        return _result(False, "Review", "Unable to finish management clearance")
    return _result(True, disposition, "Management PIN absence verified on all assigned locks")


def _rollback(code_id, message):
    try:
        result = _clear_window(code_id, "Paused")
    except Exception:
        _mark_review(code_id, "Management programming requires manual recovery")
        return _result(False, "Review", message + "; manual recovery required")
    return _result(False, result["phase"], message + (
        "; managed access cleared" if result["success"] else "; manual recovery required"
    ), unresolved_doors=result.get("unresolved_doors", []))


def activate_management_schedule(code_id):
    if not MANAGEMENT_LIVE_PROGRAMMING_ENABLED:
        raise ValueError("Recurring management programming is disabled")
    with _OPERATION_LOCK:
        plan = db.get_access_plan("management", code_id)
        _assert_management(plan)
        if plan["status"] != "Pending" or plan["enabled"]:
            raise ValueError("Only inactive management codes can be activated")
        window = _next_window(plan)
        if window is None:
            raise ValueError("No remaining authorized access windows")
        return _program_window(code_id, plan, window, activating=True)


def advance_management_schedule(code_id):
    """Clear an ended native window, then program the next authorized one.

    For a disjoint weekday schedule the new code can be programmed during
    the gap. Adjacent bounded full-day windows necessarily have a renewal
    gap while the single existing PIN is removed and recreated.
    """
    if not MANAGEMENT_LIVE_PROGRAMMING_ENABLED:
        raise ValueError("Recurring management programming is disabled")
    with _OPERATION_LOCK:
        plan = db.get_access_plan("management", code_id)
        _assert_management(plan)
        if plan["status"] != "Active" or plan["enabled"] != 1:
            raise ValueError("Management schedule is not enabled")
        state = get_management_runtime(code_id)
        if state["phase"] == "Scheduled":
            if datetime.fromisoformat(state["window_end"]) > _now():
                return _result(True, "Scheduled", "Existing native window has not ended")
            # Recompute after clearance in case processing spans another window.
            result = _clear_window(code_id, "Waiting")
            if not result["success"]:
                return result
        elif state["phase"] != "Waiting":
            raise ValueError("Management schedule requires review")

        plan = db.get_access_plan("management", code_id)
        try:
            window = _next_window(plan)
        except ValueError:
            _mark_review(code_id, "Future management policy needs review")
            return _result(False, "Review", "Future management policy needs review")
        if window is None:
            # Previous window is already verified removed. The second
            # read-only pass ensures absence before returning to editable.
            return _clear_window(code_id, "Expired")
        try:
            return _program_window(code_id, plan, window, activating=False)
        except ValueError:
            _mark_review(code_id, "Next management window requires review")
            return _result(False, "Review", "Next management window requires review")


def pause_management_schedule(code_id):
    with _OPERATION_LOCK:
        return _clear_window(code_id, "Paused")


def revoke_management_schedule(code_id):
    with _OPERATION_LOCK:
        return _clear_window(code_id, "Revoked")
