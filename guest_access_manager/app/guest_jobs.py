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

# Independent release gate: existing Schlage temporary-code schedules
# still expire natively, but automatic deletion remains off during pilot.
CHECKOUT_AUTOMATION_ENABLED = False
CHECKOUT_SCAN_SECONDS = 15
CHECKOUT_RETRY_DELAYS = (300, 900, 1800)
MAX_CHECKOUT_ATTEMPTS = 1 + len(CHECKOUT_RETRY_DELAYS)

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


def initialize_checkout_tracking():
    """Non-destructive schema upgrade and conservative restart recovery."""
    connection = db.get_connection()
    try:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS guest_checkout_cleanup (
                    reservation_id INTEGER PRIMARY KEY,
                    checkout_window TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(state IN (
                        'Running', 'Retry', 'Review', 'Complete'
                    )),
                    next_attempt_at INTEGER,
                    last_attempt_at INTEGER NOT NULL,
                    job_id TEXT NOT NULL,
                    message TEXT NOT NULL,
                    FOREIGN KEY(reservation_id)
                        REFERENCES reservations(id) ON DELETE CASCADE
                )
            """)
            # An interrupted cleanup might have reached a lock. Never
            # automatically repeat a potentially delivered command.
            connection.execute("""
                UPDATE guest_checkout_cleanup
                SET state = 'Review', next_attempt_at = NULL,
                    message = 'Checkout cleanup was interrupted; inspect access before retrying'
                WHERE state = 'Running'
            """)
    finally:
        connection.close()


def _checkout_record(connection, reservation_id, checkout_window):
    row = connection.execute("""
        SELECT attempt_count, state, next_attempt_at, last_attempt_at,
               message, job_id
        FROM guest_checkout_cleanup
        WHERE reservation_id = ? AND checkout_window = ?
    """, (reservation_id, checkout_window)).fetchone()
    return dict(row) if row else None


def _checkout_eligible(plan, row, now):
    if not plan["expired"] or plan["status"] not in ("Scheduled", "Review"):
        return False
    if row is None:
        # Review after an unrelated program/removal failure requires a
        # person, not an automatic deletion pass.
        return plan["status"] == "Scheduled"
    return (
        row["state"] == "Retry"
        and row["attempt_count"] < MAX_CHECKOUT_ATTEMPTS
        and row["next_attempt_at"] is not None
        and row["next_attempt_at"] <= now
    )


def _claim_checkout(plan, job_id):
    """Durably claim an attempt before starting a background operation."""
    now = int(time.time())
    reservation_id = plan["reservation_id"]
    connection = db.get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute("""
                SELECT status, checkin, checkout, pin IS NOT NULL AS has_pin
                FROM reservations WHERE id = ?
            """, (reservation_id,)).fetchone()
            if not current or not current["has_pin"] or current["status"] != plan["status"]:
                return None
            # The authoritative service check uses the property's time
            # zone and rejects ambiguous or invalid local times.
            _, end = guest._window(dict(current), require_unexpired=False)
            if end.astimezone(guest._property_zone()).isoformat() != plan["end"]:
                return None
            row = _checkout_record(connection, reservation_id, plan["end"])
            if not _checkout_eligible(plan, row, now):
                return None
            attempts = (row["attempt_count"] if row else 0) + 1
            connection.execute("""
                INSERT INTO guest_checkout_cleanup
                    (reservation_id, checkout_window, attempt_count, state,
                     next_attempt_at, last_attempt_at, job_id, message)
                VALUES (?, ?, ?, 'Running', NULL, ?, ?, 'Verifying expired guest access')
                ON CONFLICT(reservation_id) DO UPDATE SET
                    checkout_window = excluded.checkout_window,
                    attempt_count = excluded.attempt_count,
                    state = 'Running', next_attempt_at = NULL,
                    last_attempt_at = excluded.last_attempt_at,
                    job_id = excluded.job_id, message = excluded.message
            """, (reservation_id, plan["end"], attempts, now, job_id))
            db._guest_event(connection, reservation_id, "checkout_cleanup_started")
            return attempts
    finally:
        connection.close()


def _record_checkout_result(job, success, result):
    """Retry only if every failed door was unreadable before any command."""
    attempt = job["attempt_count"]
    unresolved = set(result.get("unresolved_doors", [])) if result else set()
    retryable = set(result.get("retryable_doors", [])) if result else set()
    next_attempt = None
    if success:
        state = "Complete"
        message = "Expired guest PIN removal verified on every assigned lock"
    elif unresolved and unresolved == retryable and attempt < MAX_CHECKOUT_ATTEMPTS:
        state = "Retry"
        next_attempt = int(time.time()) + CHECKOUT_RETRY_DELAYS[attempt - 1]
        message = "Lock availability could not be verified; retry scheduled"
    else:
        state = "Review"
        message = (
            "Automatic cleanup retry limit reached; manual verification required"
            if unresolved and unresolved == retryable
            else "Automatic checkout cleanup requires manual verification"
        )

    connection = db.get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("""
                UPDATE guest_checkout_cleanup
                SET state = ?, next_attempt_at = ?, message = ?
                WHERE reservation_id = ? AND job_id = ? AND state = 'Running'
            """, (state, next_attempt, message, job["reservation_id"], job["job_id"]))
            if cursor.rowcount != 1:
                raise RuntimeError("Checkout cleanup record no longer current")
            db._guest_event(connection, job["reservation_id"], {
                "Complete": "checkout_cleanup_completed",
                "Retry": "checkout_cleanup_retry_scheduled",
                "Review": "checkout_cleanup_review_required",
            }[state])
    finally:
        connection.close()
    return message


def _pause_checkout_retry(reservation_id):
    """A manual removal supersedes any pending automatic retry."""
    connection = db.get_connection()
    try:
        with connection:
            connection.execute("""
                UPDATE guest_checkout_cleanup
                SET state = 'Review', next_attempt_at = NULL,
                    message = 'Manual access removal requested; automatic retries paused'
                WHERE reservation_id = ? AND state = 'Retry'
            """, (reservation_id,))
    finally:
        connection.close()


def checkout_status(plan):
    """Read-only checkout status. Never includes a PIN or vendor code ID."""
    output = {
        "automation_enabled": CHECKOUT_AUTOMATION_ENABLED,
        "state": "Not scheduled",
        "attempt_count": 0,
        "max_attempts": MAX_CHECKOUT_ATTEMPTS,
        "next_attempt_at": None,
        "message": "No scheduled guest access to clean up",
    }
    # Manual operations can supersede a saved automatic attempt.
    if plan["status"] in ("Cancelled", "Pending"):
        return output
    connection = db.get_connection()
    try:
        row = _checkout_record(connection, plan["reservation_id"], plan["end"])
    finally:
        connection.close()
    if plan["status"] == "Completed":
        output.update(state="Complete", message="Guest access removed and checkout completed")
        if row:
            output["attempt_count"] = row["attempt_count"]
    elif row:
        output.update({key: row[key] for key in (
            "state", "attempt_count", "next_attempt_at", "message"
        )})
    elif plan["status"] == "Review":
        output.update(state="Review", message="Guest access requires manual verification")
    elif plan["status"] == "Scheduled":
        output.update(
            state="Due" if plan["expired"] else "Scheduled",
            message="Cleanup due at checkout" if plan["expired"] else "Scheduled for the saved checkout time"
        )
    return output


class GuestJobs:
    def __init__(self):
        self._lock = threading.Lock()
        self._active = None
        self._recent = {}
        self._scheduler_started = False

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
            if action in REMOVAL_DISPOSITIONS:
                _pause_checkout_retry(reservation_id)

            return self._admit(
                reservation_id, action, revision, owner, secrets.token_hex(16)
            )

    def _admit(self, reservation_id, action, revision, owner, job_id, attempt_count=0):
        """Caller holds the admission lock and validated its plan."""
        for previous in self._recent.values():
            previous["reveal_until"] = 0.0
        self._recent.pop(reservation_id, None)
        job = {
            "job_id": job_id,
            "reservation_id": reservation_id,
            "action": action,
            "state": "Running",
            "message": "Checking assigned locks...",
            "owner": owner,
            "revision": revision,
            "reveal_revision": None,
            "reveal_until": 0.0,
            "automatic": attempt_count > 0,
            "attempt_count": attempt_count,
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
            if job["automatic"]:
                _record_checkout_result(job, False, None)
            raise GuestJobError(job["message"], 503) from None
        return {"job_id": job["job_id"], "reservation_id": reservation_id}

    def start_due_checkout(self):
        """Start at most one eligible expiration through the same worker."""
        if not CHECKOUT_AUTOMATION_ENABLED:
            return None
        connection = db.get_connection()
        try:
            rows = connection.execute("""
                SELECT r.id FROM reservations AS r
                LEFT JOIN guest_checkout_cleanup AS c ON c.reservation_id = r.id
                WHERE r.pin IS NOT NULL
                  AND (
                    r.status = 'Scheduled'
                    OR (r.status = 'Review' AND c.state = 'Retry')
                  )
                ORDER BY r.checkout, r.id
            """).fetchall()
        finally:
            connection.close()
        for row in rows:
            reservation_id = row["id"]
            with self._lock:
                if self._active or not CHECKOUT_AUTOMATION_ENABLED:
                    return None
                try:
                    plan = _status_for(reservation_id)
                    if not plan["expired"] or not plan["can_remove"]:
                        continue
                    job_id = secrets.token_hex(16)
                    attempts = _claim_checkout(plan, job_id)
                    if attempts is None:
                        continue
                    return self._admit(
                        reservation_id, "complete", plan_revision(plan),
                        None, job_id, attempt_count=attempts
                    )
                except GuestJobError:
                    # Invalid legacy schedule, changed access, or a
                    # concurrent manual action: never guess at checkout.
                    continue
        return None

    def start_checkout_scheduler(self):
        """Start only when the deliberate automatic-cleanup gate is on."""
        if not CHECKOUT_AUTOMATION_ENABLED:
            return False
        with self._lock:
            if self._scheduler_started:
                return False
            self._scheduler_started = True
            try:
                threading.Thread(
                    target=self._checkout_loop,
                    name="gam-checkout-scheduler", daemon=True
                ).start()
            except Exception:
                self._scheduler_started = False
                raise
            return True

    def _checkout_loop(self):
        # The DB is authoritative; scanning after restart catches any
        # checkout that happened while Home Assistant was offline.
        while True:
            try:
                self.start_due_checkout()
            except Exception as error:
                print("Checkout scheduler failed:", type(error).__name__, flush=True)
            time.sleep(CHECKOUT_SCAN_SECONDS)

    def _run(self, job):
        reservation_id = job["reservation_id"]
        action = job["action"]
        success = False
        message = "Operation did not complete; refresh status before retrying"
        reveal_revision = None
        result = None
        try:
            # Serializes real Schlage commands with the management pilot.
            # The service uses an RLock so its nested acquisition is safe.
            with _OPERATION_LOCK:
                current = _status_for(reservation_id)
                if plan_revision(current) != job["revision"]:
                    raise GuestJobError("Reservation changed; no action taken")
                _validate_action(action, current)
                if job["automatic"] and not CHECKOUT_AUTOMATION_ENABLED:
                    raise GuestJobError("Automatic checkout cleanup is disabled")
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
                        reservation_id, REMOVAL_DISPOSITIONS[action],
                        automatic=job["automatic"]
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
            if job["automatic"]:
                try:
                    message = _record_checkout_result(job, success, result)
                except Exception as error:
                    # A persisted Running row prevents an untracked retry;
                    # restart recovery converts it to Review.
                    print("Checkout result could not be saved:", type(error).__name__, flush=True)
                    success = False
                    message = "Checkout cleanup tracking requires manual review"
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
