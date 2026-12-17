"""Background renewal of *already activated* recurring management access.

The worker scans persisted native windows every 15 seconds. In this release
it runs in read-only preview mode. Both explicit release gates must be on
before it can change a lock or a management record.
"""
import threading
from datetime import datetime, timezone

import database as db
import management_service as management
from access_service import _OPERATION_LOCK
from guest_jobs import guest_jobs

MANAGEMENT_AUTOMATIC_RENEWAL_ENABLED = False
SCAN_SECONDS = 15


def live_renewal_enabled():
    return (
        MANAGEMENT_AUTOMATIC_RENEWAL_ENABLED
        and management.MANAGEMENT_LIVE_PROGRAMMING_ENABLED
    )


def _due_windows(now):
    """Read tracked active records; never infer activation from saved policy."""
    conn = db.get_connection()
    try:
        rows = conn.execute("""
            SELECT m.id AS code_id, r.phase, r.window_start, r.window_end
            FROM management_runtime AS r
            JOIN management_codes AS m ON m.id = r.code_id
            WHERE m.status = 'Active' AND m.enabled = 1
              AND r.phase IN ('Scheduled', 'Waiting')
        """).fetchall()
    finally:
        conn.close()

    due = []
    invalid = []
    for row in rows:
        code_id = row["code_id"]
        if row["phase"] == "Waiting":
            # The last window was verified removed before the app stopped.
            due.append((datetime.min.replace(tzinfo=timezone.utc), code_id))
            continue
        try:
            start = datetime.fromisoformat(row["window_start"])
            end = datetime.fromisoformat(row["window_end"])
            if (
                start.tzinfo is None or start.utcoffset() is None
                or end.tzinfo is None or end.utcoffset() is None
                or end <= start
            ):
                raise ValueError("Invalid tracked window")
        except (ValueError, TypeError, OverflowError):
            invalid.append(code_id)
            continue
        if end <= now:
            due.append((end.astimezone(timezone.utc), code_id))
    return [code_id for _, code_id in sorted(due)], sorted(invalid)


class ManagementRenewalWorker:
    def __init__(self):
        self._guard = threading.Lock()
        self._scan_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._last_scan_at = None
        self._due_count = None
        self._invalid_count = None
        self._scan_ok = None
        self._message = "Waiting for the first schedule check"
        self._working = False
        # If an external operation failed and its result could not be
        # recorded, stop dispatching commands until an operator investigates.
        self._suspended = False

    def snapshot(self):
        """Safe status for the existing administrator-only preview endpoint."""
        with self._guard:
            return {
                "running": bool(self._thread and self._thread.is_alive()),
                "live_renewal_enabled": live_renewal_enabled(),
                "suspended": self._suspended,
                "working": self._working,
                "scan_interval_seconds": SCAN_SECONDS,
                "last_scan_at": self._last_scan_at,
                "due_count": self._due_count,
                "invalid_count": self._invalid_count,
                "scan_ok": self._scan_ok,
                "message": self._message,
            }

    def _note(self, message, **fields):
        with self._guard:
            self._message = message
            for key, value in fields.items():
                setattr(self, "_" + key, value)

    def _record_candidates(self, due, invalid):
        self._note(
            "Schedule check completed",
            last_scan_at=management._now().isoformat(),
            due_count=len(due), invalid_count=len(invalid), scan_ok=True,
        )

    def _review(self, code_id):
        # No new external command is sent. Persist review only while the
        # record is still active or an operation remains unresolved.
        plan = db.get_access_plan("management", code_id)
        runtime = management.get_management_runtime(code_id)
        if (
            plan["status"] == "Active"
            or runtime["phase"] in ("Programming", "Clearing")
        ):
            management._mark_review(
                code_id, "Automatic renewal needs review; inspect assigned locks"
            )

    def scan_once(self):
        """Check due windows; process at most one under the shared lock."""
        if not self._scan_lock.acquire(blocking=False):
            return False
        acquired = False
        try:
            try:
                due, invalid = _due_windows(management._now())
                self._record_candidates(due, invalid)
            except Exception as error:
                print("Management schedule scan failed:", type(error).__name__, flush=True)
                self._note("Unable to read tracked schedules", scan_ok=False, due_count=None,
                           invalid_count=None)
                return False

            if self.snapshot()["suspended"]:
                self._note("Renewal suspended; inspect application logs and lock status")
                return False
            if not live_renewal_enabled():
                self._note("Preview only — no lock commands sent")
                return False
            if not due and not invalid:
                self._note("No management windows due")
                return False
            if self._stop.is_set() or guest_jobs.busy():
                self._note("Renewal deferred while another access operation runs")
                return False
            acquired = _OPERATION_LOCK.acquire(blocking=False)
            if not acquired:
                self._note("Renewal deferred while another lock operation runs")
                return False

            # Recheck under the same lock that all guest and pilot command
            # paths use, rather than acting on a stale outside-lock read.
            if self._stop.is_set() or not live_renewal_enabled() or guest_jobs.busy():
                self._note("Renewal deferred")
                return False
            try:
                due, invalid = _due_windows(management._now())
                self._record_candidates(due, invalid)
            except Exception as error:
                print("Management schedule recheck failed:", type(error).__name__, flush=True)
                self._note("Unable to recheck tracked schedules", scan_ok=False,
                           due_count=None, invalid_count=None)
                return False

            if not due and not invalid:
                self._note("No management windows due")
                return False
            code_id = invalid[0] if invalid else due[0]
            self._note("Processing a due management window", working=True)
            try:
                if not live_renewal_enabled() or self._stop.is_set():
                    self._note("Renewal disabled")
                    return False
                if invalid:
                    self._review(code_id)
                    self._note("Invalid tracked window marked for manual review")
                    return True

                result = management.advance_management_schedule(code_id)
                if not result["success"]:
                    # The service normally persists Paused or Review. If
                    # a result is inconsistent, fail closed rather than loop.
                    self._review(code_id)
                    self._note("Renewal stopped for a management code; review its status")
                    return True
                self._note("Management window transition verified")
                return True
            except Exception as error:
                print("Management renewal failed:", type(error).__name__, flush=True)
                try:
                    self._review(code_id)
                    self._note("Management renewal requires manual review")
                except Exception as persistence_error:
                    print("Management renewal review could not be recorded:",
                          type(persistence_error).__name__, flush=True)
                    self._note(
                        "Renewal suspended; a failed operation could not be recorded",
                        suspended=True,
                    )
                return False
            finally:
                with self._guard:
                    self._working = False
        finally:
            if acquired:
                _OPERATION_LOCK.release()
            self._scan_lock.release()

    def start(self):
        """Start an inert read-only monitor even while the release gates are off."""
        with self._guard:
            if self._thread and self._thread.is_alive():
                return False
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run, name="gam-management-renewal", daemon=True
            )
            try:
                self._thread.start()
            except Exception:
                self._thread = None
                raise
            return True

    def _run(self):
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception as error:
                print("Management scheduler failed:", type(error).__name__, flush=True)
                self._note(
                    "Unexpected scheduler error; renewal suspended",
                    scan_ok=False, suspended=True, working=False,
                )
            self._stop.wait(SCAN_SECONDS)

    def stop(self, timeout=5):
        """Stop between scans for graceful shutdown or isolated testing."""
        self._stop.set()
        with self._guard:
            thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout)


management_renewal = ManagementRenewalWorker()
