"""Confirmed, background recurring management actions; no PINs in responses."""
import hashlib
import json
import secrets
import threading

import database as db
import management_service as service
from management_jobs import management_renewal, live_renewal_enabled
from access_service import _OPERATION_LOCK
from guest_jobs import guest_jobs

ACTIONS = ("activate", "pause", "revoke")


class ManagementActionError(ValueError):
    def __init__(self, message, status=409):
        super().__init__(message)
        self.status = status


def _read_action_plan(code_id):
    """Take one database snapshot, including a fingerprint of the saved PIN.

    Only the digest leaves this module. The keyed PIN lookup and vendor code
    IDs are never sent to the browser, and the plaintext PIN is never read here.
    """
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN")
            plan = service._plan(conn, code_id)
            runtime = service._runtime(conn, code_id)
            record = conn.execute("""
                SELECT pin_lookup, updated_at FROM management_codes WHERE id = ?
            """, (code_id,)).fetchone()
            claims = conn.execute("""
                SELECT door_id, operation_id FROM management_code_doors
                WHERE management_code_id = ? AND operation_id IS NOT NULL
                ORDER BY door_id
            """, (code_id,)).fetchall()
            fingerprint = {
                "plan": plan, "runtime": runtime, "record": dict(record),
                "claims": [dict(row) for row in claims],
            }
            revision = hashlib.sha256(
                json.dumps(fingerprint, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            return plan, runtime, bool(claims), revision
    finally:
        conn.close()


def _policy_actions(code_id):
    plan, runtime, claimed, revision = _read_action_plan(code_id)
    phase = runtime["phase"] if runtime else "Not activated"
    is_regular = not plan["code_name"].strip().upper().startswith("TEST ")
    can_remove = bool(
        is_regular and plan["has_pin"] and plan["doors"] and runtime
        and plan["status"] in ("Active", "Review")
        and phase in ("Scheduled", "Waiting", "Review")
        and not claimed
    )
    ready = (
        is_regular and plan["status"] == "Pending" and not plan["enabled"]
        and plan["has_pin"] and bool(plan["doors"])
        and phase in ("Not activated", "Paused", "Expired")
        and not claimed
        and all(d["enabled"] == 1 and d["entity_id"]
                and d["programming_status"] == "Pending"
                and d["schlage_code_id"] is None for d in plan["doors"])
    )
    try:
        ready = bool(ready and service._next_window(plan) is not None)
    except ValueError:
        ready = False

    scheduler = management_renewal.snapshot()
    activation_enabled = (
        live_renewal_enabled() and scheduler["running"]
        and scheduler["scan_ok"] is True and not scheduler["suspended"]
    )
    if plan["status"] == "Revoked":
        message = "Revoked — no recurring access"
    elif not is_regular:
        message = "Use the A101 timed PIN test for this record"
    elif claimed or phase in ("Programming", "Clearing"):
        message = "A lock operation is unresolved; verify recovery before retrying"
    elif can_remove:
        message = "Pause keeps the saved PIN; revoke removes it after verified lock clearance"
    elif not activation_enabled:
        message = "Live activation is disabled until pilot acceptance and automatic renewal are enabled"
    elif ready:
        message = "Ready to activate; each assigned lock must verify the authorized window"
    else:
        message = "Review the saved policy and assigned locks before activating"

    return {
        "revision": revision,
        "can_activate": bool(activation_enabled and ready),
        "can_pause": can_remove,
        "can_revoke": can_remove,
        "message": message,
    }


def _validate(action, revision, policy):
    if action not in ACTIONS:
        raise ManagementActionError("Unknown recurring management action", 400)
    if not isinstance(revision, str) or not secrets.compare_digest(revision, policy["revision"]):
        raise ManagementActionError("The saved policy or lock status changed; refresh and confirm again")
    if not policy["can_" + action]:
        raise ManagementActionError(policy["message"])


class ManagementActions:
    def __init__(self):
        self._guard = threading.Lock()
        self._active = None
        self._recent = {}

    def busy(self):
        with self._guard:
            return self._active is not None

    def snapshot(self, code_id):
        result = _policy_actions(code_id)
        with self._guard:
            job = self._recent.get(code_id)
            result["job"] = dict(job) if job else None
            result["busy"] = self._active is not None
            if self._active:
                result["busy_code_id"] = self._active["code_id"]
            else:
                result["busy_code_id"] = None
        # Disabling browser controls is convenience only; start() and the
        # operation itself repeat admission and state checks.
        if result["busy"] or guest_jobs.busy() or management_renewal.snapshot()["working"]:
            for action in ACTIONS:
                result["can_" + action] = False
        return result

    def start(self, code_id, action, revision):
        """Admit at most one operation; perform lock I/O off the HTTP thread."""
        with self._guard:
            if self._active:
                raise ManagementActionError("Another recurring management operation is running")
            if guest_jobs.busy() or management_renewal.snapshot()["working"]:
                raise ManagementActionError("Another lock operation is running; try again when it finishes")
            policy = _policy_actions(code_id)
            _validate(action, revision, policy)
            job = {
                "job_id": secrets.token_hex(16), "code_id": code_id,
                "action": action, "state": "Running",
                "message": "Checking assigned locks...",
            }
            self._recent.pop(code_id, None)
            self._recent[code_id] = job
            while len(self._recent) > 100:
                del self._recent[next(iter(self._recent))]
            self._active = job
            try:
                threading.Thread(
                    target=self._run, args=(job, revision),
                    name="gam-management-action", daemon=True,
                ).start()
            except Exception:
                self._active = None
                job["state"] = "Failed"
                job["message"] = "Unable to start recurring management operation"
                raise ManagementActionError(job["message"], 503) from None
            return {"job_id": job["job_id"], "code_id": code_id}

    def _run(self, job, revision):
        success = False
        message = "Operation did not complete; refresh the lock status before retrying"
        acquired = False
        try:
            acquired = _OPERATION_LOCK.acquire(blocking=False)
            if not acquired or guest_jobs.busy() or management_renewal.snapshot()["working"]:
                raise ManagementActionError("Another lock operation is running; no command sent")
            code_id = job["code_id"]
            action = job["action"]
            _validate(action, revision, _policy_actions(code_id))
            operations = {
                "activate": service.activate_management_schedule,
                "pause": service.pause_management_schedule,
                "revoke": service.revoke_management_schedule,
            }
            result = operations[action](code_id)
            success = bool(result["success"])
            message = result["message"]
        except ManagementActionError as error:
            message = str(error)
        except Exception as error:
            print("Recurring management action failed:", type(error).__name__, flush=True)
            if acquired:
                try:
                    state = service.get_management_runtime(job["code_id"])
                    if state["phase"] in ("Programming", "Clearing"):
                        service._mark_review(
                            job["code_id"], "Interrupted management action; verify assigned locks"
                        )
                        message = "Interrupted operation; assigned locks require review"
                except Exception as recovery_error:
                    print("Recurring management review could not be saved:",
                          type(recovery_error).__name__, flush=True)
                    message = "Unable to confirm saved state; inspect locks before retrying"
        finally:
            if acquired:
                _OPERATION_LOCK.release()
            with self._guard:
                job["state"] = "Succeeded" if success else "Failed"
                job["message"] = message
                self._active = None


management_actions = ManagementActions()
