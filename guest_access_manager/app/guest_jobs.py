"""Bounded background worker for reservation-wide lock operations.

No worker starts at import time. Guest programming and PIN issuance remain
disabled by guest_service's release gate. Only one guest operation can run
at a time; persisted per-door records are the recovery source after restart.
PINs are never placed in job results or returned through a status request.
"""
import hashlib
import json
import secrets
import threading
import time

import database as db
import guest_service as guest
from access_service import _OPERATION_LOCK

REVEAL_SECONDS = 30
MAX_RECENT_JOBS = 100
REMOVAL_DISPOSITIONS = {
    "remove": "Pending",
    "cancel": "Cancelled",
    "complete": "Completed",
}
ACTIONS = ("program", "reveal", *REMOVAL_DISPOSITIONS)


class GuestJobError(ValueError):
    def __init__(self, message, status=409):
        super().__init__(message)
        self.status = status


def plan_revision(plan):
    """Detect changed access details before an approved operation begins."""
    details = {
        key: plan[key] for key in (
            "reservation_id", "reservation_number", "status", "start", "end"
        )
    }
    fields = (
        "door_id", "entity_id", "enabled", "programming_status",
        "schlage_code_id", "pin_verified", "programmed_at",
        "removed_at", "last_attempt_at", "attempt_count"
    )
    details["doors"] = [
        [door.get(key) for key in fields]
        for door in sorted(plan["doors"], key=lambda item: item["door_id"])
    ]
    return hashlib.sha256(
        json.dumps(details, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _session_key(session_token):
    if not isinstance(session_token, str) or not session_token:
        raise GuestJobError("Staff login required", 403)
    return hashlib.sha256(session_token.encode()).hexdigest()


def _validate_action(action, plan):
    if action not in ACTIONS:
        raise GuestJobError("Unknown guest access action", 400)
    # Readiness comes from the service and is also rechecked there.
    if action in ("program", "reveal") and not plan["live_programming_enabled"]:
        raise GuestJobError("Live guest programming and PIN issuance are disabled", 409)
    if action == "program" and not plan["can_program"]:
        raise GuestJobError("Reservation cannot be programmed; refresh its status")
    if action == "reveal" and not plan["can_reveal"]:
        raise GuestJobError("Guest PIN is not ready to issue")
    if action in REMOVAL_DISPOSITIONS and not plan["can_remove"]:
        raise GuestJobError("No scheduled or review-required guest access to remove")
    if action == "complete" and not plan["expired"]:
        raise GuestJobError("Checkout has not occurred")


def _status_for(reservation_id):
    try:
        return guest.get_guest_access_status(reservation_id)
    except ValueError:
        raise GuestJobError("Reservation or access schedule needs review") from None


class GuestJobs:
    def __init__(self):
        self._lock = threading.Lock()
        self._active = None
        self._recent = {}

    def busy(self, reservation_id=None):
        """An admitted job blocks edits until the worker releases it."""
        with self._lock:
            return self._active is not None and (
                reservation_id is None or self._active["reservation_id"] == reservation_id
            )

    def snapshot(self, reservation_id, session_token):
        """Return a safe status snapshot BEFORE the caller reads the DB."""
        owner = _session_key(session_token)
        with self._lock:
            job = self._recent.get(reservation_id)
            result = None
            if job:
                result = {
                    key: job[key] for key in (
                        "job_id", "reservation_id", "action", "state", "message"
                    )
                }
                result["pin_ready"] = bool(
                    job["action"] == "reveal"
                    and job["state"] == "Succeeded"
                    and job["owner"] == owner
                    and time.monotonic() < job["reveal_until"]
                )
            return {
                "busy": self._active is not None,
                "busy_reservation_id": (
                    self._active["reservation_id"] if self._active else None
                ),
                "job": result,
            }

    def start(self, reservation_id, action, revision, session_token):
        owner = _session_key(session_token)
        with self._lock:
            if self._active:
                raise GuestJobError("Another guest access operation is running")
            plan = _status_for(reservation_id)
            if not secrets.compare_digest(plan_revision(plan), revision):
                raise GuestJobError("Reservation or lock status changed; refresh and confirm again")
            _validate_action(action, plan)

            # No old reveal proof may survive admission of another job.
            for previous in self._recent.values():
                previous["reveal_until"] = 0.0
            self._recent.pop(reservation_id, None)
            job = {
                "job_id": secrets.token_hex(16),
                "reservation_id": reservation_id,
                "action": action,
                "state": "Running",
                "message": "Checking assigned locks...",
                "owner": owner,
                "revision": revision,
                "reveal_revision": None,
                "reveal_until": 0.0,
            }
            self._recent[reservation_id] = job
            while len(self._recent) > MAX_RECENT_JOBS:
                del self._recent[next(iter(self._recent))]
            self._active = job
            try:
                threading.Thread(
                    target=self._run, args=(job,),
                    name="gam-guest-access", daemon=True
                ).start()
            except Exception:
                self._active = None
                job["state"] = "Failed"
                job["message"] = "Unable to start background operation"
                raise GuestJobError(job["message"], 503) from None
            return {"job_id": job["job_id"], "reservation_id": reservation_id}

    def _run(self, job):
        reservation_id = job["reservation_id"]
        action = job["action"]
        success = False
        message = "Operation did not complete; refresh status before retrying"
        reveal_revision = None
        try:
            # Serializes real Schlage commands with the management pilot.
            # The service uses an RLock so its nested acquisition is safe.
            with _OPERATION_LOCK:
                current = _status_for(reservation_id)
                if plan_revision(current) != job["revision"]:
                    raise GuestJobError("Reservation changed; no action taken")
                _validate_action(action, current)
                if action == "program":
                    result = guest.program_guest_access(reservation_id)
                elif action == "reveal":
                    # Reverify every lock; deliberately discard the returned PIN.
                    guest.reveal_guest_pin(reservation_id)
                    after = _status_for(reservation_id)
                    if not after["can_reveal"] or plan_revision(after) != job["revision"]:
                        raise GuestJobError("Access changed; do not issue a PIN")
                    reveal_revision = plan_revision(after)
                    result = {"success": True, "message": "All assigned locks reverified"}
                else:
                    result = guest.remove_guest_access(
                        reservation_id, REMOVAL_DISPOSITIONS[action]
                    )
                success = bool(result["success"])
                message = result["message"]
        except GuestJobError as error:
            message = str(error)
        except ValueError:
            message = "Access operation could not be verified; refresh status before retrying"
        except Exception as error:
            # Never print exception contents or PINs. Unknown outcomes
            # must not trigger automatic command retries.
            print("Guest background operation failed:", type(error).__name__, flush=True)
        finally:
            if not success and action != "reveal":
                try:
                    state = db.get_access_plan("guest", reservation_id)["status"]
                    if state in ("Preparing", "Removing"):
                        db.mark_guest_access_review(reservation_id)
                        message = "Interrupted operation; lock access requires review"
                except Exception:
                    message = "Unable to confirm database status; inspect locks before retrying"
            with self._lock:
                job["state"] = "Succeeded" if success else "Failed"
                job["message"] = message
                if success and reveal_revision is not None:
                    job["reveal_revision"] = reveal_revision
                    job["reveal_until"] = time.monotonic() + REVEAL_SECONDS
                self._active = None

    def claim_pin(self, reservation_id, job_id, session_token):
        """Single-use verified PIN disclosure, bound to the requesting session.

        The proof expires quickly; the PIN itself is read from encrypted
        storage only at claim time, never stored in the worker or snapshots.
        """
        owner = _session_key(session_token)
        with self._lock:
            if self._active:
                raise GuestJobError("An access operation is running; reverify before issuing a PIN")
            job = self._recent.get(reservation_id)
            if not (
                job and job["job_id"] == job_id and job["owner"] == owner
                and job["action"] == "reveal" and job["state"] == "Succeeded"
                and time.monotonic() < job["reveal_until"]
            ):
                raise GuestJobError("PIN verification expired or unavailable; reverify first")
            # Consume even if the later DB read fails.
            job["reveal_until"] = 0.0
            plan = _status_for(reservation_id)
            if not plan["can_reveal"] or plan_revision(plan) != job["reveal_revision"]:
                raise GuestJobError("Access changed; reverify before issuing a PIN")
            pin = db.get_guest_access_pin(reservation_id, for_display=True)
            # Check that the saved window did not expire during the database read.
            current = _status_for(reservation_id)
            if (
                not current["can_reveal"]
                or plan_revision(current) != job["reveal_revision"]
            ):
                raise GuestJobError("Access changed or ended; reverify before issuing a PIN")
            return pin


guest_jobs = GuestJobs()
