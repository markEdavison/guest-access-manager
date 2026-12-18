
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import json
def get_admin_settings():
    """Read initial administrator settings from Home Assistant."""
    with open("/data/options.json", "r", encoding="utf-8") as file:
        options = json.load(file)

    return (
        options.get("admin_username", ""),
        options.get("admin_password", "")
    )
from database import initialize_database
from database import get_connection
from database import save_reservation
from database import get_reservations
from database import cancel_reservation
from database import update_reservation
from database import get_configuration_summary
from database import get_rooms
from database import get_doors
from database import set_door_enabled
from database import get_management_codes
from database import save_management_code
from database import update_management_code
from database import revoke_management_code
from database import get_management_code_pin
from guest_service import get_guest_access_status
from guest_email import get_guest_email_preview, sample_email
from management_schedule import get_management_schedule
from management_service import initialize_management_runtime, get_management_runtime
from management_jobs import management_renewal
from management_actions import management_actions, ManagementActionError
from guest_jobs import (
    guest_jobs, plan_revision, GuestJobError, ACTIONS,
    initialize_checkout_tracking, checkout_status
)
from access_service import (
    get_management_pilot_status,
    program_management_pilot,
    remove_management_pilot,
    reconcile_management_pilot,
    PILOT_DOOR_ID, _OPERATION_LOCK
)

# The existing authenticated management-code handler dispatches these
# explicit actions. No action runs automatically or from a GET request.
PILOT_ACTIONS = {
    "/program-management-test": program_management_pilot,
    "/remove-management-test": remove_management_pilot,
    "/reconcile-management-test": reconcile_management_pilot
}


def record_pilot_window(code_id, result):
    status = get_management_pilot_status(code_id)
    door = status["door"]
    if door["programming_status"] != "Programmed":
        raise RuntimeError("Test programming result is no longer current")

    details = {
        "management_code_id": code_id,
        "schlage_code_id": door["schlage_code_id"],
        "programmed_at": door["programmed_at"],
        "start": result["start"],
        "end": result["end"]
    }
    connection = get_connection()
    try:
        with connection:
            connection.execute(
                "INSERT INTO access_events (door_id, event_type, details) "
                "VALUES (?, ?, ?)",
                (PILOT_DOOR_ID, "management_pilot_programmed",
                 json.dumps(details))
            )
    finally:
        connection.close()


def get_management_pilot_states(codes):
    # Persisted time windows are tied to the verified Schlage ID and
    # programming timestamp, so a previous test's times are not reused.
    connection = get_connection()
    try:
        events = connection.execute(
            "SELECT details FROM access_events "
            "WHERE door_id = ? AND event_type = ? ORDER BY id DESC",
            (PILOT_DOOR_ID, "management_pilot_programmed")
        ).fetchall()
    finally:
        connection.close()

    windows = {}
    for event in events:
        try:
            item = json.loads(event["details"])
            key = (
                item["management_code_id"], item["schlage_code_id"],
                item["programmed_at"]
            )
            if key not in windows:
                windows[key] = {"start": item["start"], "end": item["end"]}
        except (ValueError, TypeError, KeyError):
            continue

    tests = []
    for code in codes:
        if not code["code_name"].strip().upper().startswith("TEST "):
            continue
        try:
            status = get_management_pilot_status(code["id"])
        except ValueError:
            continue
        door = status["door"]
        if door["programming_status"] == "Programmed":
            status["window"] = windows.get((
                code["id"], door["schlage_code_id"], door["programmed_at"]
            ))
        else:
            status["window"] = None
        tests.append(status)
    return tests


from urllib.parse import parse_qs
PORT = 8099
# Keep the web server restricted to Home Assistant ingress.
# Direct network access remains disabled during development.
HOST = "0.0.0.0"

class GuestAccessHandler(BaseHTTPRequestHandler):

    def _guest_json(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _guest_post(self, content_length):
        from http.cookies import SimpleCookie
        from sessions import get_session_user
        from auth import verify_csrf_token

        try:
            cookies = SimpleCookie()
            cookies.load(self.headers.get("Cookie", ""))
            session = cookies.get("gam_session")
            token = session.value if session else None
        except Exception:
            token = None
            cookies = SimpleCookie()

        user = get_session_user(token)
        if not user or user.get("role") != "admin":
            self._guest_json(403, {"success": False, "error": "Administrator access required"})
            return

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            self._guest_json(415, {"success": False, "error": "Invalid request content type"})
            return

        try:
            form = parse_qs(
                self.rfile.read(content_length).decode("utf-8"),
                keep_blank_values=True, max_num_fields=6
            )
            csrf_cookie = cookies.get("gam_csrf")
            supplied = form.get("csrf_token", [])
            if not csrf_cookie or len(supplied) != 1 or not verify_csrf_token(
                supplied[0], csrf_cookie.value
            ):
                raise GuestJobError("Invalid security token", 403)

            expected_fields = (
                {"csrf_token", "reservation_id", "job_id"}
                if self.path == "/guest-access-claim-pin"
                else {"csrf_token", "reservation_id", "action", "revision", "confirm"}
            )
            if set(form) != expected_fields or any(len(v) != 1 for v in form.values()):
                raise GuestJobError("Invalid guest access request", 400)

            fields = {k: v[0] for k, v in form.items()}
            raw_id = fields["reservation_id"]
            if (
                not raw_id.isascii() or not raw_id.isdigit()
                or len(raw_id) > 18 or int(raw_id) < 1
            ):
                raise GuestJobError("Invalid reservation ID", 400)
            reservation_id = int(raw_id)

            if self.path == "/guest-access-claim-pin":
                job_id = fields["job_id"]
                if len(job_id) != 32 or any(c not in "0123456789abcdef" for c in job_id):
                    raise GuestJobError("Invalid verification request", 400)
                pin = guest_jobs.claim_pin(reservation_id, job_id, token)
                self._guest_json(200, {"success": True, "pin": pin})
                return

            revision = fields["revision"]
            if (
                fields["action"] not in ACTIONS or fields["confirm"] != "1"
                or len(revision) != 64
                or any(c not in "0123456789abcdef" for c in revision)
            ):
                raise GuestJobError("Confirm the current guest access plan first", 400)

            result = guest_jobs.start(reservation_id, fields["action"], revision, token)
            self._guest_json(202, {"success": True, **result})

        except GuestJobError as error:
            self._guest_json(error.status, {"success": False, "error": str(error)})
        except (UnicodeDecodeError, ValueError):
            self._guest_json(400, {"success": False, "error": "Invalid or outdated guest access request"})
        except Exception as error:
            print("Guest access request failed:", type(error).__name__, flush=True)
            self._guest_json(500, {
                "success": False,
                "error": "Unable to complete request; refresh status before retrying"
            })

    def _management_schedule_post(self, content_length):
        from http.cookies import SimpleCookie
        from sessions import get_session_user
        from auth import verify_csrf_token

        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
            session = cookies.get("gam_session")
            token = session.value if session else None
        except Exception:
            cookies = SimpleCookie()
            token = None

        user = get_session_user(token)
        if not user or user.get("role") != "admin":
            self._guest_json(403, {"success": False, "error": "Administrator access required"})
            return
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            self._guest_json(415, {"success": False, "error": "Invalid request content type"})
            return
        try:
            form = parse_qs(
                self.rfile.read(content_length).decode("utf-8"),
                keep_blank_values=True, max_num_fields=5
            )
            csrf = cookies.get("gam_csrf")
            supplied = form.get("csrf_token", [])
            if not csrf or len(supplied) != 1 or not verify_csrf_token(supplied[0], csrf.value):
                raise ManagementActionError("Invalid security token", 403)
            if (
                set(form) != {"code_id", "action", "revision", "confirm", "csrf_token"}
                or any(len(values) != 1 for values in form.values())
            ):
                raise ManagementActionError("Invalid recurring management request", 400)
            fields = {key: values[0] for key, values in form.items()}
            raw_id, revision = fields["code_id"], fields["revision"]
            if (
                not raw_id.isascii() or not raw_id.isdigit()
                or len(raw_id) > 18 or int(raw_id) < 1
                or fields["confirm"] != "1"
                or len(revision) != 64
                or any(c not in "0123456789abcdef" for c in revision)
            ):
                raise ManagementActionError("Confirm the current saved policy first", 400)
            result = management_actions.start(int(raw_id), fields["action"], revision)
            self._guest_json(202, {"success": True, **result})
        except ManagementActionError as error:
            self._guest_json(error.status, {"success": False, "error": str(error)})
        except (UnicodeDecodeError, ValueError):
            self._guest_json(400, {"success": False, "error": "Invalid or outdated management request"})
        except Exception as error:
            print("Management schedule request failed:", type(error).__name__, flush=True)
            self._guest_json(500, {
                "success": False,
                "error": "Unable to complete request; refresh status before retrying"
            })

    def do_POST(self):
        from sessions import get_session_user
        # Reject oversized or invalid login requests.
        try:
            content_length = int(
                self.headers.get("Content-Length", "0")
            )
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return

        if content_length <= 0 or content_length > 4096:
            self.send_error(413, "Invalid request size")
            return
        if self.path in ("/guest-access-action", "/guest-access-claim-pin"):
            self._guest_post(content_length)
            return
        if self.path == "/management-schedule-action":
            self._management_schedule_post(content_length)
            return

        if self.path in (
            "/save-management-code",
            "/update-management-code",
            "/revoke-management-code",
            "/reveal-management-pin",
            *PILOT_ACTIONS
        ):
            from http.cookies import SimpleCookie
            from auth import verify_csrf_token

            def send_management_result(status, payload):
                data = json.dumps(payload).encode("utf-8")

                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            user = get_session_user(token)

            if not user or user.get("role") != "admin":
                send_management_result(403, {
                    "success": False,
                    "error": "Administrator access required"
                })
                return

            csrf_cookie = cookies.get("gam_csrf")
            expected_token = (
                csrf_cookie.value if csrf_cookie else None
            )

            try:
                body = self.rfile.read(content_length)

                form = parse_qs(
                    body.decode("utf-8"),
                    keep_blank_values=True,
                    max_num_fields=100
                )

                submitted_tokens = form.get("csrf_token", [])

            except (UnicodeDecodeError, ValueError):
                send_management_result(400, {
                    "success": False,
                    "error": "Invalid management code request"
                })
                return

            if (
                not expected_token
                or len(submitted_tokens) != 1
                or not verify_csrf_token(
                    submitted_tokens[0], expected_token
                )
            ):
                send_management_result(403, {
                    "success": False,
                    "error": "Invalid security token"
                })
                return

            if self.path in PILOT_ACTIONS:
                content_type = self.headers.get("Content-Type", "")
                if content_type.split(";", 1)[0].strip().lower() != \
                        "application/x-www-form-urlencoded":
                    send_management_result(415, {
                        "success": False,
                        "error": "Invalid test request content type"
                    })
                    return

            def field(name, default=""):
                values = form.get(name, [default])

                if len(values) != 1:
                    raise ValueError("Invalid form field: " + name)

                return values[0].strip()

            try:
                code_id = None

                if self.path != "/save-management-code":
                    code_id = int(field("code_id"))

                    if code_id <= 0:
                        raise ValueError("Invalid management code ID")

                if self.path in PILOT_ACTIONS:
                    if field("confirm") != "1":
                        raise ValueError("Confirm the test operation first")

                    if guest_jobs.busy():
                        send_management_result(409, {
                            "success": False,
                            "error": "A guest access operation is running. Try again when it finishes."
                        })
                        return
                    if not _OPERATION_LOCK.acquire(blocking=False):
                        send_management_result(409, {
                            "success": False,
                            "error": "Another lock operation is running. Try again when it finishes."
                        })
                        return
                    try:
                        result = PILOT_ACTIONS[self.path](code_id)
                    finally:
                        _OPERATION_LOCK.release()
                    if (
                        self.path == "/program-management-test"
                        and result["success"]
                    ):
                        try:
                            record_pilot_window(code_id, result)
                        except Exception:
                            # The lock may have been programmed successfully;
                            # do not misreport that it failed or retry it.
                            print("Unable to save test time window", flush=True)
                            result["message"] += (
                                "; time-window history could not be saved"
                            )
                            result["window_recorded"] = False

                    if not result["success"]:
                        result["error"] = result["message"]

                    send_management_result(
                        200 if result["success"] else 409, result
                    )
                    return

                if self.path == "/reveal-management-pin":
                    pin = get_management_code_pin(code_id)

                    send_management_result(200, {
                        "success": True,
                        "pin": pin
                    })
                    return

                if self.path == "/revoke-management-code":
                    if not _OPERATION_LOCK.acquire(blocking=False):
                        send_management_result(409, {"success": False, "error": "Another lock operation is running"})
                        return
                    try:
                        revoke_management_code(code_id)
                    finally:
                        _OPERATION_LOCK.release()

                    send_management_result(200, {
                        "success": True,
                        "message": "Management code revoked"
                    })
                    return
                    
                all_day_value = field("all_day", "0")

                if all_day_value not in ("0", "1"):
                    raise ValueError("Invalid access schedule")

                arguments = (
                    field("code_name"),
                    field("pin"),
                    form.get("allowed_days", []),
                    all_day_value == "1",
                    field("start_time"),
                    field("end_time"),
                    field("effective_date"),
                    field("expiration_date"),
                    form.get("doors", [])
                )

                if not _OPERATION_LOCK.acquire(blocking=False):
                    send_management_result(409, {"success": False, "error": "Another lock operation is running"})
                    return
                try:
                    if self.path == "/save-management-code":
                        code_id = save_management_code(*arguments)
                        message = "Management code saved"

                    else:
                        update_management_code(
                            code_id,
                            *arguments
                        )
                        message = "Management code updated"

                finally:
                    _OPERATION_LOCK.release()

                send_management_result(200, {
                    "success": True,
                    "code_id": code_id,
                    "message": message
                })

            except ValueError as error:
                send_management_result(400, {
                    "success": False,
                    "error": str(error)
                })

            except Exception as error:
                print(
                    "Management code operation failed:",
                    type(error).__name__,
                    flush=True
                )

                send_management_result(500, {
                    "success": False,
                    "error": (
                        "Test operation could not be completed; refresh "
                        "the test status before retrying"
                        if self.path in PILOT_ACTIONS
                        else "Unable to save management code"
                    )
                })

            return 

        if self.path == "/set-door-enabled":
            from http.cookies import SimpleCookie
            from auth import verify_csrf_token
            from urllib.request import Request, urlopen

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            user = get_session_user(token)

            if not user or user.get("role") != "admin":
                self.send_error(403, "Administrator access required")
                return

            csrf_cookie = cookies.get("gam_csrf")
            expected_token = csrf_cookie.value if csrf_cookie else None

            try:
                body = self.rfile.read(content_length)

                form = parse_qs(
                    body.decode("utf-8"),
                    keep_blank_values=True,
                    max_num_fields=10
                )

                submitted_tokens = form.get("csrf_token", [])

            except (UnicodeDecodeError, ValueError):
                self.send_error(400, "Invalid lock request")
                return

            if (
                not expected_token
                or len(submitted_tokens) != 1
                or not verify_csrf_token(
                    submitted_tokens[0], expected_token
                )
            ):
                self.send_error(403, "Invalid security token")
                return

            door_ids = form.get("door_id", [])
            enabled_values = form.get("enabled", [])

            if (
                len(door_ids) != 1
                or len(enabled_values) != 1
                or enabled_values[0] not in ("0", "1")
            ):
                self.send_error(400, "Invalid lock settings")
                return

            if guest_jobs.busy():
                self.send_error(409, "Guest access operation is running")
                return
            door_id = door_ids[0]
            enabled = enabled_values[0] == "1"

            try:
                door = next(
                    (
                        item for item in get_doors()
                        if item["door_id"] == door_id
                    ),
                    None
                )

                if door is None:
                    self.send_error(404, "Lock not found")
                    return

                if enabled:
                    supervisor_token = os.environ.get(
                        "SUPERVISOR_TOKEN", ""
                    )

                    request = Request(
                        "http://supervisor/core/api/states/"
                        + door["entity_id"],
                        headers={
                            "Authorization":
                                f"Bearer {supervisor_token}"
                        }
                    )

                    try:
                        with urlopen(request, timeout=10) as response:
                            entity = json.load(response)

                        if (
                            entity.get("entity_id") != door["entity_id"]
                            or entity.get("state") not in (
                                "locked", "unlocked"
                            )
                        ):
                            self.send_error(
                                409, "Lock is not available"
                            )
                            return

                    except Exception:
                        self.send_error(
                            409, "Unable to verify lock availability"
                        )
                        return

                if not _OPERATION_LOCK.acquire(blocking=False):
                    self.send_error(409, "Another lock operation is running")
                    return
                try:
                    set_door_enabled(door_id, enabled)
                finally:
                    _OPERATION_LOCK.release()

                data = json.dumps({
                    "success": True,
                    "door_id": door_id,
                    "enabled": enabled
                }).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            except ValueError as error:
                self.send_error(409, str(error))

            except Exception as error:
                print(
                    "Lock configuration failed:",
                    type(error).__name__,
                    flush=True
                )
                self.send_error(500, "Unable to update lock")

            return
        if self.path == "/cancel-reservation":
            from http.cookies import SimpleCookie
            from auth import verify_csrf_token

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            if get_session_user(token) is None:
                self.send_error(403, "Staff login required")
                return

            csrf_cookie = cookies.get("gam_csrf")
            expected_token = csrf_cookie.value if csrf_cookie else None

            try:
                body = self.rfile.read(content_length)
                form = parse_qs(
                    body.decode("utf-8"),
                    keep_blank_values=True,
                    max_num_fields=10
                )
                submitted_tokens = form.get("csrf_token", [])
            except (UnicodeDecodeError, ValueError):
                self.send_error(400, "Invalid cancellation request")
                return

            if (
                not expected_token
                or len(submitted_tokens) != 1
                or not verify_csrf_token(
                    submitted_tokens[0], expected_token
                )
            ):
                self.send_error(403, "Invalid security token")
                return


            try:
                reservation_ids = form.get("reservation_id", [])

                if len(reservation_ids) != 1:
                    raise ValueError()

                reservation_id = int(reservation_ids[0])

                if reservation_id <= 0:
                    raise ValueError()

            except ValueError:
                self.send_error(400, "Invalid reservation ID")
                return

            if guest_jobs.busy(reservation_id):
                self.send_error(409, "Guest access operation is running")
                return
            try:
                cancelled = cancel_reservation(reservation_id)
            except Exception:
                self.send_error(500, "Database error")
                return

            if not cancelled:
                self.send_error(409, "Reservation cannot be cancelled")
                return

            self.send_response(303)
            self.send_header("Location", "./")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
            
        if self.path in ("/save-reservation", "/update-reservation"):
            from http.cookies import SimpleCookie

            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            user = get_session_user(token)

            if user is None:
                self.send_error(403, "Staff login required")
                return
            from auth import verify_csrf_token

            csrf_cookie = cookies.get("gam_csrf")
            expected_token = (
                csrf_cookie.value if csrf_cookie else None
            )

            if not expected_token:
                self.send_error(403, "Missing security token")
                return

            try:
                body = self.rfile.read(content_length)
                form = parse_qs(
                    body.decode("utf-8"),
                    keep_blank_values=True,
                    max_num_fields=50
                )
                submitted_tokens = form.get("csrf_token", [])
            except (UnicodeDecodeError, ValueError):
                self.send_error(400, "Invalid reservation form")
                return

            if (
                len(submitted_tokens) != 1
                or not verify_csrf_token(
                    submitted_tokens[0], expected_token
                )
            ):
                self.send_error(403, "Invalid security token")
                return

            fields = (
                "reservation_number",
                "guest_name",
                "guest_email",
                "checkin",
                "checkout"
            )

            selected_rooms = list(dict.fromkeys(
                form.get("rooms", [])
            ))

            if not selected_rooms or len(selected_rooms) > 32:
                self.send_error(400, "Select between 1 and 32 rooms")
                return

            valid_rooms = {
                room["room_id"] for room in get_rooms()
            }

            if any(
                room not in valid_rooms
                for room in selected_rooms
            ):
                self.send_error(400, "Invalid room selection")
                return

            if any(
                len(form.get(field, [])) != 1
                or not form[field][0].strip()
                for field in fields
            ):
                self.send_error(400, "Missing or invalid reservation fields")
                return

            reservation = {
                field: form[field][0].strip()
                for field in fields
            }

            if reservation["checkout"] <= reservation["checkin"]:
                self.send_error(400, "Checkout must be after check-in")
                return

            from datetime import datetime

            try:
                checkin_dt = datetime.fromisoformat(
                    reservation["checkin"]
                )
                checkout_dt = datetime.fromisoformat(
                    reservation["checkout"]
                )
            except ValueError:
                self.send_error(400, "Invalid reservation dates")
                return

            if (
                checkin_dt.tzinfo is not None
                or checkout_dt.tzinfo is not None
            ):
                self.send_error(400, "Use local reservation times")
                return

            if checkout_dt <= checkin_dt:
                self.send_error(400, "Checkout must be after check-in")
                return

            reservation["checkin"] = checkin_dt.isoformat(
                timespec="minutes"
            )

            reservation["checkout"] = checkout_dt.isoformat(
                timespec="minutes"
            )

            from email.utils import parseaddr

            email = reservation["guest_email"]
            parsed_email = parseaddr(email)[1]

            if (
                parsed_email != email
                or email.count("@") != 1
                or not email.split("@")[0]
                or "." not in email.split("@")[-1]
                or any(char.isspace() for char in email)
            ):
                self.send_error(400, "Invalid guest email address")
                return


            import sqlite3

            try:
                if self.path == "/update-reservation":
                    reservation_ids = form.get("reservation_id", [])

                    if len(reservation_ids) != 1:
                        self.send_error(400, "Invalid reservation ID")
                        return

                    try:
                        reservation_id = int(reservation_ids[0])
                        if reservation_id <= 0:
                            raise ValueError()
                    except ValueError:
                        self.send_error(400, "Invalid reservation ID")
                        return


                    if guest_jobs.busy(reservation_id):
                        self.send_error(409, "Guest access operation is running")
                        return

                    updated = update_reservation(
                        reservation_id,
                        reservation["reservation_number"],
                        reservation["guest_name"],
                        reservation["guest_email"],
                        reservation["checkin"],
                        reservation["checkout"],
                        selected_rooms
                    )

                    if not updated:
                        self.send_error(409, "Reservation cannot be edited")
                        return

                else:
                    reservation_id = save_reservation(
                        reservation["reservation_number"],
                        reservation["guest_name"],
                        reservation["guest_email"],
                        reservation["checkin"],
                        reservation["checkout"],
                        selected_rooms
                    )
            except ValueError as error:
                self.send_error(400, str(error))
                return
            except sqlite3.IntegrityError:
                self.send_error(409, "Reservation number already exists")
                return

            except sqlite3.Error as error:
                print(
                    "DATABASE ERROR:",
                    str(error),
                    flush=True
                )
                self.send_error(500, "Unable to save reservation")
                return

            
            self.send_response(303)
            self.send_header("Location", "./")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
            from email.utils import parseaddr

            email = reservation["guest_email"]

            if (
                len(email) > 254
                or any(char.isspace() for char in email)
                or parseaddr(email)[1] != email
                or email.count("@") != 1
                or "." not in email.split("@")[1]
            ):
                self.send_error(400, "Invalid guest email")
                return            
        if self.path == "/logout":
            from http.cookies import SimpleCookie
            from sessions import delete_session

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            # Keep logout disabled until CSRF and
            # request-origin checks are implemented.

            from auth import verify_csrf_token

            csrf_cookie = cookies.get("gam_csrf")
            expected_token = (
                csrf_cookie.value if csrf_cookie else None
            )

            if not token or not expected_token:
                self.send_error(403, "Invalid logout request")
                return


            # Verify the submitted logout security token.
            try:
                body = self.rfile.read(content_length)
                form = parse_qs(
                    body.decode("utf-8"),
                    keep_blank_values=True,
                    max_num_fields=50
                )
                submitted_tokens = form.get("csrf_token", [])
            except (UnicodeDecodeError, ValueError):
                self.send_error(400, "Invalid logout form")
                return

            if (
                len(submitted_tokens) != 1
                or not verify_csrf_token(
                    submitted_tokens[0], expected_token
                )
            ):
                self.send_error(403, "Invalid security token")
                return


            # Invalidate the session in SQLite.
            delete_session(token)

            # Clear the browser's session cookie.
            expired_cookie = SimpleCookie()
            expired_cookie["gam_session"] = ""
            expired_cookie["gam_session"]["path"] = "/"
            expired_cookie["gam_session"]["httponly"] = True
            expired_cookie["gam_session"]["samesite"] = "Strict"
            expired_cookie["gam_session"]["max-age"] = 0

            self.send_response(303)
            self.send_header(
                "Set-Cookie",
                expired_cookie["gam_session"].OutputString()
            )
            self.send_header("Location", "login")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path != "/login":
            self.send_error(404, "Not Found")
            return

        # Accept only standard HTML form submissions.
        content_type = self.headers.get("Content-Type", "")

        if content_type.split(";", 1)[0].strip().lower() != \
                "application/x-www-form-urlencoded":
            self.send_error(415, "Unsupported Media Type")
            return

        try:
            body = self.rfile.read(content_length)
            form = parse_qs(
                body.decode("utf-8"),
                keep_blank_values=True,
                max_num_fields=10
            )
        except (UnicodeDecodeError, ValueError):
            self.send_error(400, "Invalid login form")
            return

        from http.cookies import SimpleCookie
        from auth import verify_csrf_token

        cookies = SimpleCookie()

        try:
            cookies.load(self.headers.get("Cookie", ""))
            csrf_cookie = cookies.get("gam_csrf")
            expected_token = (
                csrf_cookie.value if csrf_cookie else None
            )
        except Exception:
            expected_token = None

        submitted_tokens = form.get("csrf_token", [])

        if len(submitted_tokens) != 1 or not verify_csrf_token(
            submitted_tokens[0], expected_token
        ):
            self.send_error(403, "Invalid security token")
            return

        usernames = form.get("username", [])
        passwords = form.get("password", [])

        if len(usernames) != 1 or len(passwords) != 1:
            self.send_error(400, "Invalid login fields")
            return

        username = usernames[0].strip()
        password = passwords[0]

        if (
            not username
            or not password
            or len(username) > 100
            or len(password) > 1024
        ):
            self.send_error(400, "Invalid login fields")
            return

        from auth import login_is_rate_limited, ip_is_rate_limited

        # Use the direct connection address for now.
        # Proxy-aware client identification must be
        # configured before LAN deployment.
        source_ip = self.client_address[0]

        if (
            login_is_rate_limited(username, source_ip)
            or ip_is_rate_limited(source_ip)
        ):
            self.send_error(429, "Too many login attempts")
            return

        # Login remains disabled until CSRF validation,
        # authentication, and rate limiting are connected.
        
        from auth import authenticate_staff_user

        # Verify credentials without enabling login yet.
        staff_user = authenticate_staff_user(
            username,
            password
        )

        if staff_user is None:
            from auth import record_login_attempt

            record_login_attempt(
                username,
                source_ip,
                False
            )
            self.send_error(401, "Invalid username or password")
            return

        # Record successful credential verification.
        # A login session is not created yet.
        from auth import record_login_attempt

        record_login_attempt(
            username,
            source_ip,
            True
        )

        from sessions import save_session

        # Create a session token after successful
        # credential verification.
        session_token = save_session(staff_user["id"])

        # Prepare the authenticated session cookie.
        session_cookie = SimpleCookie()
        session_cookie["gam_session"] = session_token
        session_cookie["gam_session"]["path"] = "/"
        session_cookie["gam_session"]["httponly"] = True
        session_cookie["gam_session"]["samesite"] = "Strict"
        session_cookie["gam_session"]["max-age"] = 28800

        # The cookie is not sent until login is enabled.
        # HTTPS deployment will require the Secure flag.

    
        # Send the authenticated session cookie.
        self.send_response(303)
        self.send_header(
            "Set-Cookie",
            session_cookie["gam_session"].OutputString()
        )
        self.send_header("Location", "./")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return

    def do_GET(self):
        if self.path == "/SC_Logo.svg":
            try:
                with open("/app/SC_Logo.svg", "rb") as file:
                    data = file.read()

                self.send_response(200)
                self.send_header("Content-Type", "image/svg+xml")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            except OSError:
                self.send_error(404, "Logo not found")

            return
        if self.path == "/logout":
            # Logout will be implemented as a protected
            # POST request to prevent unwanted logouts.
            self.send_error(405, "Use POST to log out")
            return

        if self.path == "/login":
            from auth import create_csrf_token
            from http.cookies import SimpleCookie

            try:
                csrf_token = create_csrf_token()

                with open("/app/login.html", "r", encoding="utf-8") as file:
                    html = file.read()

                html = html.replace(
                    "{{CSRF_TOKEN}}",
                    csrf_token
                )
                data = html.encode("utf-8")

                cookie = SimpleCookie()
                cookie["gam_csrf"] = csrf_token
                cookie["gam_csrf"]["path"] = "/"
                cookie["gam_csrf"]["httponly"] = True
                cookie["gam_csrf"]["samesite"] = "Strict"
                # Secure=True will be required for HTTPS deployment.

                self.send_response(200)
                self.send_header(
                    "Content-Type",
                    "text/html; charset=utf-8"
                )
                self.send_header(
                    "Set-Cookie",
                    cookie["gam_csrf"].OutputString()
                )
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            except OSError:
                self.send_error(500, "Login page unavailable")

            return

        if self.path == "/staff-check":
 
            # Only trust identity headers from Home Assistant Supervisor.
            trusted_proxy = self.client_address[0] == "172.30.32.2"

            if trusted_proxy:
                username = self.headers.get(
                    "X-Remote-User-Name", ""
                )
                user_id = self.headers.get(
                    "X-Remote-User-Id", ""
                )
            else:
                username = ""
                user_id = ""

            result = {
                "authenticated": bool(user_id),
                "front_desk": bool(user_id and username == "frontdesk")
            }

            data = json.dumps(result).encode("utf-8")
            self.send_response(200 if user_id else 403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/a101-codes":
            from urllib.request import Request, urlopen

            token = os.environ.get("SUPERVISOR_TOKEN", "")

            request = Request(
                "http://supervisor/core/api/services/schlage/get_codes?return_response",
                data=json.dumps({
                    "entity_id": "lock.a101_main"
                }).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json"
                },
                method="POST"
            )

            try:
                with urlopen(request, timeout=15) as response:
                    result = json.load(response)

                # Return code names and IDs only. Never expose PINs.
                service_data = result.get("service_response", {})

                codes = []

                if isinstance(service_data, dict):
                    lock_data = service_data.get("lock.a101_main", {})

                    if isinstance(lock_data, dict):
                        for code_id, details in lock_data.items():
                            if isinstance(details, dict):
                                codes.append({
                                    "id": str(code_id),
                                    "name": details.get("name", "")
                                })
                                
                output = json.dumps({
                    "success": True,
                    "response_received": bool(service_data),
                    "codes": codes
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(output)))
                self.end_headers()
                self.wfile.write(output)

            except Exception as error:
                print(
                    "A101 code retrieval failed:",
                    type(error).__name__,
                    flush=True
                )
                self.send_error(502, "Unable to retrieve A101 codes")
            return
        if self.path == "/lock-status":
            from http.cookies import SimpleCookie
            from sessions import get_session_user
            from urllib.request import Request, urlopen

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                session_token = session.value if session else None
            except Exception:
                session_token = None

            if get_session_user(session_token) is None:
                self.send_error(403, "Staff login required")
                return

            token = os.environ.get("SUPERVISOR_TOKEN", "")

            request = Request(
                "http://supervisor/core/api/states",
                headers={"Authorization": f"Bearer {token}"}
            )

            try:
                doors = get_doors()

                with urlopen(request, timeout=10) as response:
                    states = json.load(response)

                entities = {
                    entity["entity_id"]: entity
                    for entity in states
                    if entity.get("entity_id")
                }
                locks = []

                for door in doors:
                    entity = entities.get(door["entity_id"])
                    attributes = entity.get("attributes", {}) if entity else {}
                    battery = attributes.get("battery_level")

                    battery_entity_id = (
                        door["entity_id"].replace("lock.", "sensor.", 1)
                        + "_battery"
                    )

                    battery_entity = entities.get(battery_entity_id)

                    if battery_entity:
                        try:
                            value = float(battery_entity.get("state"))

                            if 0 <= value <= 100:
                                battery = round(value)

                        except (TypeError, ValueError):
                            pass
                            
                    locks.append({
                        "door_id": door["door_id"],
                        "entity_id": door["entity_id"],
                        "detected": entity is not None,
                        "state": entity.get("state", "unknown")
                            if entity else "not_detected",
                        "battery": battery
                    })

                data = json.dumps({
                    "locks": locks
                }).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            except Exception as error:
                print(
                    "Lock status check failed:",
                    type(error).__name__,
                    flush=True
                )
                self.send_error(502, "Unable to retrieve lock status")

            return
        if self.path == "/a101-status":
            from urllib.request import Request, urlopen

            token = os.environ.get("SUPERVISOR_TOKEN", "")
            request = Request(
                "http://supervisor/core/api/states/lock.a101_main",
                headers={"Authorization": f"Bearer {token}"}
            )

            try:
                with urlopen(request, timeout=10) as response:
                    result = json.load(response)

                data = json.dumps({
                    "entity_id": result.get("entity_id"),
                    "state": result.get("state")
                }).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except Exception as error:
                print("A101 status check failed:", type(error).__name__, flush=True)
                self.send_error(502, "Unable to read A101 status")
            return
        if self.path.partition("?")[0] == "/management-schedule":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            user = get_session_user(token)
            if not user or user.get("role") != "admin":
                self._guest_json(403, {"error": "Administrator access required"})
                return

            try:
                query = parse_qs(
                    self.path.partition("?")[2],
                    keep_blank_values=True, max_num_fields=2
                )
                values = query.get("code_id", [])
                if (
                    set(query) != {"code_id"} or len(values) != 1
                    or not values[0].isascii() or not values[0].isdigit()
                    or len(values[0]) > 18 or int(values[0]) < 1
                ):
                    raise ValueError
                code_id = int(values[0])
            except ValueError:
                self._guest_json(400, {"error": "Invalid management code ID"})
                return

            try:
                plan = get_management_schedule(code_id)
                plan["runtime"] = get_management_runtime(code_id)
                plan["scheduler"] = management_renewal.snapshot()
                plan["actions"] = management_actions.snapshot(code_id)
                self._guest_json(200, plan)
            except ValueError:
                self._guest_json(409, {"error": "Management code or schedule needs review"})
            except Exception as error:
                print("Management schedule preview failed:", type(error).__name__, flush=True)
                self._guest_json(500, {"error": "Unable to calculate management schedule"})
            return

        if self.path == "/management-codes":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            user = get_session_user(token)

            if not user or user.get("role") != "admin":
                self.send_error(403, "Administrator access required")
                return

            try:
                codes = get_management_codes()

                body = json.dumps({
                    "codes": codes,
                    "pilot_tests": get_management_pilot_states(codes)
                }).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            except Exception as error:
                print(
                    "Management codes error:",
                    type(error).__name__,
                    flush=True
                )
                self.send_error(500, "Unable to retrieve management codes")

            return
        if self.path == "/doors":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            user = get_session_user(token)

            if user is None:
                self.send_error(403, "Staff login required")
                return

            try:
                doors = get_doors()
                body = json.dumps({
                    "doors": doors,
                    "can_manage": user.get("role") == "admin"
                }).encode("utf-8")
            except Exception:
                self.send_error(500, "Unable to retrieve doors")
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/rooms":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            if get_session_user(token) is None:
                self.send_error(403, "Staff login required")
                return

            try:
                rooms = get_rooms()
                body = json.dumps({
                    "rooms": rooms
                }).encode("utf-8")
            except Exception:
                self.send_error(500, "Unable to retrieve rooms")
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return


        if self.path == "/configuration-summary":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            if get_session_user(token) is None:
                self.send_error(403, "Staff login required")
                return

            try:
                summary = get_configuration_summary()
                body = json.dumps(summary).encode("utf-8")
            except Exception:
                self.send_error(500, "Configuration database error")
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return


        # Read-only access plan and background progress. A GET never sends
        # commands or returns a PIN.
        if self.path.partition("?")[0] == "/guest-access-plan":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            user = get_session_user(token)
            if not user or user.get("role") != "admin":
                self.send_error(403, "Administrator access required")
                return

            try:
                query = parse_qs(
                    self.path.partition("?")[2],
                    keep_blank_values=True,
                    max_num_fields=2
                )
                values = query.get("reservation_id", [])
                if (
                    set(query) != {"reservation_id"}
                    or len(values) != 1
                    or not values[0].isascii()
                    or not values[0].isdigit()
                    or len(values[0]) > 18
                    or int(values[0]) < 1
                ):
                    raise ValueError("Invalid reservation ID")
                reservation_id = int(values[0])
            except ValueError:
                self.send_error(400, "Invalid reservation ID")
                return

            try:
                # Snapshot before the DB read so a completed job cannot
                # be paired with a pre-completion database snapshot.
                job_state = guest_jobs.snapshot(reservation_id, token)
                plan = get_guest_access_status(reservation_id)
                # Allowlist dashboard fields. Do not send PINs,
                # vendor code identifiers or internal error details.
                output = {
                    key: plan[key] for key in (
                        "reservation_id", "reservation_number", "status",
                        "start", "end", "door_count", "unavailable_doors",
                        "all_doors_configured_and_enabled",
                        "verified_door_count", "expired",
                        "can_program", "can_reveal", "can_remove",
                        "live_programming_enabled"
                    )
                }
                output["preview_only"] = not plan["live_programming_enabled"]
                output["revision"] = plan_revision(plan)
                output.update(job_state)
                output["checkout_cleanup"] = checkout_status(plan)
                try:
                    output["email"] = get_guest_email_preview(reservation_id)
                    output["email"]["sample"] = sample_email()
                except ValueError:
                    output["email"] = {
                        "available": False,
                        "message": "Email preview unavailable; review the saved reservation"
                    }
                output["doors"] = [
                    {
                        "door_id": door["door_id"],
                        "entity_id": door["entity_id"],
                        "enabled": door["enabled"] == 1,
                        "programming_status": door["programming_status"],
                        "verified": bool(
                            door["programming_status"] == "Programmed"
                            and door["pin_verified"] == 1
                            and door["schlage_code_id"]
                        )
                    }
                    for door in plan["doors"]
                ]
                data = json.dumps(output).encode("utf-8")
            except ValueError:
                self.send_error(409, "Reservation or access schedule needs review")
                return
            except Exception as error:
                print("Guest access preview failed:",
                      type(error).__name__, flush=True)
                self.send_error(500, "Unable to load guest access plan")
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if self.path == "/reservations":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()

            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            if get_session_user(token) is None:
                self.send_error(403, "Staff login required")
                return

            try:
                reservations = get_reservations()
                data = json.dumps({
                    "reservations": reservations
                }).encode("utf-8")
            except Exception:
                self.send_error(500, "Unable to retrieve reservations")
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return


        if self.path == "/check-test-reservation":
            from http.cookies import SimpleCookie
            from sessions import get_session_user

            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get("Cookie", ""))
                session = cookies.get("gam_session")
                token = session.value if session else None
            except Exception:
                token = None

            if get_session_user(token) is None:
                self.send_error(403, "Staff login required")
                return

            with get_connection() as connection:
                row = connection.execute(
                    "SELECT id FROM reservations WHERE reservation_number = ?",
                    ("TEST001",)
                ).fetchone()

            data = json.dumps({
                "reservation_found": row is not None
            }).encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/api-test":
            from urllib.request import Request, urlopen

            token = os.environ.get("SUPERVISOR_TOKEN", "")

            print("SUPERVISOR_TOKEN present:", bool(token), flush=True)

            print(
                "Supervisor-related environment variables:",
                [
                    name for name in os.environ
                    if "SUPERVISOR" in name or "HASSIO" in name
                ],
                flush=True
            )            
            if not token:
                self.send_error(503, "API token unavailable")
                return

            request = Request(
                "http://supervisor/core/api/",
                headers={"Authorization": f"Bearer {token}"}
            )

            try:
                with urlopen(request, timeout=10) as response:
                    result = response.read()
                    status = response.status
            except Exception:
                self.send_error(502, "Home Assistant API unavailable")
                return

            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)
            return

        if self.path == "/health":
            try:
                with get_connection() as connection:
                    rows = connection.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type='table' ORDER BY name"
                    ).fetchall()

                tables = [row["name"] for row in rows]
                required = {
                    "reservations",
                    "reservation_doors",
                    "access_events"
                }

                result = {
                    "": "OK" if required.issubset(tables) else "INCOMPLETE",
                    "tables": tables
                }
                status = 200 if required.issubset(tables) else 503

            except Exception:
                result = {"": "ERROR"}
                status = 503

            data = json.dumps(result).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        # Require a valid staff session for the reservation page.
        from http.cookies import SimpleCookie
        from sessions import get_session_user

        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
            session_cookie = cookies.get("gam_session")
            token = session_cookie.value if session_cookie else None
        except Exception:
            token = None

        user = get_session_user(token)

        if user is None:
            self.send_response(302)
            self.send_header("Location", "login")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        html = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Squire Creek | Golf House Guest Access</title>
            <meta name="viewport" content="width=device-width, initial-scale=1">

            <style>
                * {
                    box-sizing: border-box;
                }

                body {
                    font-family: Arial, Helvetica, sans-serif;
                    background: #f1f5f9;
                    color: #243247;
                    margin: 0;
                    padding: 24px;
                    font-size: 14px;
                }

                h1 {
                    background: #172d46;
                    color: white;
                    padding: 24px;
                    margin: -24px -24px 24px;
                    font-size: 26px;
                    font-weight: 600;
                }

                h2, h3 {
                    color: #172d46;
                    margin-top: 24px;
                }

                form {
                    background: white;
                    padding: 20px;
                    border-radius: 10px;
                    border: 1px solid #dce3eb;
                }

                input:not([type="checkbox"]):not([type="hidden"]),
                select {
                    padding: 10px 12px;
                    border: 1px solid #cbd5e1;
                    border-radius: 6px;
                    font-size: 14px;
                    background: white;
                    color: #243247;
                }

                input:focus, select:focus {
                    outline: 2px solid #93bce5;
                }

                input[type="checkbox"] {
                    accent-color: #2463a0;
                    cursor: pointer;
                }

                button {
                    background: #2463a0;
                    color: white;
                    border: none;
                    border-radius: 6px;
                    padding: 10px 16px;
                    font-size: 14px;
                    cursor: pointer;
                }

                button:hover {
                    background: #194d80;
                }

                button:disabled {
                    background: #94a3b8;
                    cursor: not-allowed;
                }

                table {
                    width: 100%;
                    border-collapse: collapse;
                    background: white;
                    font-size: 13px;
                }

                th {
                    background: #223c58;
                    color: white;
                    text-align: left;
                    padding: 12px;
                }

                td {
                    padding: 12px;
                    border-bottom: 1px solid #e2e8f0;
                }

                tr:nth-child(even) {
                    background: #f8fafc;
                }

                fieldset {
                    background: white;
                    border: 1px solid #cbd5e1;
                    border-radius: 8px;
                    padding: 14px;
                    margin-bottom: 10px;
                }

                legend {
                    color: #172d46;
                    font-weight: bold;
                    padding: 0 8px;
                }

                #suite-room-list {
                    display: grid;
                    grid-template-columns:
                        repeat(auto-fit, minmax(280px, 1fr));
                    gap: 12px;
                    margin-top: 16px;
                }

                #selected-room-count {
                    color: #2463a0;
                    font-size: 18px;
                }

                a {
                    color: #2463a0;
                }

                #main-navigation {
                    display: flex;
                    flex-wrap: wrap;
                    gap: 6px;
                    background: #223c58;
                    padding: 10px 24px;
                    margin: -24px -24px 24px;
                }

                #main-navigation button {
                    background: transparent;
                    color: #dce6f0;
                    padding: 12px 16px;
                    border-radius: 6px;
                    font-size: 14px;
                    font-weight: 500;
                }

                #main-navigation button:hover {
                    background: #345675;
                    color: white;
                }

                #main-navigation button.active {
                    background: #397bb6;
                    color: white;
                }

                .page-section {
                    display: none;
                }

                .page-section.active {
                    display: block;
                }

                .stats-grid {
                    display: grid;
                    grid-template-columns:
                        repeat(auto-fit, minmax(200px, 1fr));
                    gap: 20px;
                    margin: 20px 0;
                }

                .stat-card {
                    background: white;
                    border: 1px solid #dce3eb;
                    border-left: 4px solid #397bb6;
                    border-radius: 10px;
                    padding: 24px;
                    box-shadow: 0 2px 6px rgba(0, 0, 0, 0.05);
                }

                .stat-label {
                    font-size: 14px;
                    font-weight: 500;
                    color: #64748b;
                    margin-bottom: 12px;
                }

                .stat-value {
                    font-size: 36px;
                    font-weight: 700;
                    color: #172d46;
                }

                .app-header {
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    gap: 20px;
                    background: #172d46;
                    color: white;
                    padding: 22px 24px;
                    margin: -24px -24px 24px;
                }
.app-brand {
    display: flex;
    align-items: center;
    gap: 24px;
}

.club-logo {
    width: 180px;
    height: auto;
    flex-shrink: 0;
    filter: brightness(0) invert(1);
}

@media (max-width: 700px) {
    .app-brand {
        flex-direction: column;
        align-items: flex-start;
        gap: 10px;
    }

    .club-logo {
        width: 140px;
    }
}
                .app-header h1 {
                    background: none;
                    padding: 0;
                    margin: 0;
                    font-size: 28px;
                    font-weight: 600;
                }

                .app-subtitle {
                    color: #b8c9dc;
                    font-size: 13px;
                    margin-top: 6px;
                    letter-spacing: 0.5px;
                }

                .logout-form {
                    background: transparent;
                    border: none;
                    padding: 0;
                    margin: 0;
                }

                .logout-form button {
                    background: transparent;
                    border: 1px solid #7890aa;
                    color: white;
                    padding: 9px 18px;
                    white-space: nowrap;
                }

                .logout-form button:hover {
                    background: #345675;
                }

                .reservation-grid {
                    display: grid;
                    grid-template-columns:
                        repeat(auto-fit, minmax(240px, 1fr));
                    gap: 20px;
                    margin-bottom: 24px;
                }

                .form-field {
                    display: flex;
                    flex-direction: column;
                    gap: 8px;
                    min-width: 0;
                }

                .form-field label {
                    font-size: 13px;
                    font-weight: 600;
                    color: #475569;
                }

                .form-field input {
                    width: 100%;
                    min-height: 42px;
                }

                #reservation-form {
                    padding: 24px;
                }

                #reservation-form h3 {
                    font-size: 17px;
                    margin: 24px 0 18px;
                    padding-bottom: 10px;
                    border-bottom: 1px solid #e2e8f0;
                }

                #reservation-form h3:first-of-type {
                    margin-top: 0;
                }

                #suite-room-list {
                    grid-template-columns:
                        repeat(auto-fit, minmax(280px, 1fr));
                    gap: 16px;
                }

                #suite-room-list fieldset {
                    background: #f8fafc;
                    padding: 16px;
                    margin: 0;
                    min-width: 0;
                }

                .room-option {
                    display: inline-flex;
                    align-items: center;
                    gap: 8px;
                    background: white;
                    border: 1px solid #cbd5e1;
                    border-radius: 6px;
                    padding: 10px 12px;
                    margin: 6px 6px 0 0;
                    cursor: pointer;
                    white-space: nowrap;
                }

                .room-option:hover {
                    background: #e8f1fa;
                    border-color: #397bb6;
                }

                .room-option:has(input:checked) {
                    background: #dbeafe;
                    border-color: #397bb6;
                    color: #194d80;
                }

                .room-option input {
                    width: 18px;
                    height: 18px;
                    margin: 0;
                }

                .secondary-button {
                    background: white;
                    color: #475569;
                    border: 1px solid #cbd5e1;
                    margin-left: 10px;
                }

                .secondary-button:hover {
                    background: #e2e8f0;
                    color: #172d46;
                }

                #reservation-submit,
                #reservation-reset {
                    margin-top: 20px;
                    min-width: 140px;
                    padding: 12px 20px;
                }

                #reservation-message {
                    color: #64748b;
                    font-size: 13px;
                    margin-top: 14px;
                }

                #room-selection {
                    container-type: inline-size;
                }

                #suite-room-list {
                    grid-template-columns: 1fr;
                }

                @container (min-width: 576px) {
                    #suite-room-list {
                        grid-template-columns: repeat(2, minmax(0, 1fr));
                    }
                }

                @container (min-width: 1168px) {
                    #suite-room-list {
                        grid-template-columns: repeat(4, minmax(0, 1fr));
                    }
                }

                @container (min-width: 2352px) {
                    #suite-room-list {
                        grid-template-columns: repeat(8, minmax(0, 1fr));
                    }
                }

                .suite-select {
                    display: flex;
                    align-items: center;
                    gap: 6px;
                    font-weight: 600;
                    margin-bottom: 12px;
                    cursor: pointer;
                }

                .suite-room-grid {
                    display: grid;
                    grid-template-columns: repeat(2, minmax(0, 1fr));
                    gap: 8px;
                }

                .suite-room-grid .room-option {
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    margin: 0;
                    padding: 10px 6px;
                    min-width: 0;
                    min-height: 42px;
                }

                .suite-room-grid .room-option input {
                    flex-shrink: 0;
                }
#saved-reservations .reservation-edit,
#saved-reservations .reservation-cancel {
    width: 80px;
    padding: 7px 10px;
    margin: 2px 4px;
    font-size: 13px;
    font-weight: 600;
    border-radius: 5px;
    cursor: pointer;
    white-space: nowrap;
}

#saved-reservations .reservation-edit {
    background: #2563eb;
    color: white;
    border: 1px solid #2563eb;
}

#saved-reservations .reservation-cancel {
    background: white;
    color: #dc2626;
    border: 1px solid #dc2626;
}

#saved-reservations .reservation-edit:hover {
    background: #1d4ed8;
}

#saved-reservations .reservation-cancel:hover {
    background: #fef2f2;
}

#saved-reservations button:disabled {
    opacity: 0.4;
    cursor: not-allowed;
}
#saved-reservations th:nth-child(6),
#saved-reservations th:nth-child(7),
#saved-reservations td:nth-child(6),
#saved-reservations td:nth-child(7) {
    min-width: 115px;
    white-space: nowrap;
}

#saved-reservations td:nth-child(4) {
    max-width: 320px;
    white-space: normal;
    overflow-wrap: anywhere;
}

#saved-reservations td:nth-child(9) {
    text-align: center;
}

#saved-reservations .reservation-date {
    font-weight: 500;
}

#saved-reservations .reservation-time {
    color: #64748b;
    margin-top: 4px;
    font-size: 12px;
}
#saved-reservations .status-pending {
    color: #15803d;
    font-weight: 600;
}

#saved-reservations .status-cancelled {
    color: #94a3b8;
    font-weight: 500;
}

#saved-reservations .status-completed {
    color: #64748b;
    font-weight: 500;
}

#saved-reservations .status-active {
    color: #2563eb;
    font-weight: 600;
}
#property-locks {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
    gap: 16px;
}

.lock-suite-card {
    background: white;
    border: 1px solid #dbe1e8;
    border-radius: 8px;
    padding: 16px;
    min-width: 0;
}

.lock-suite-card h3 {
    margin: 0 0 12px;
    color: #1e3a5f;
}

.lock-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 0;
    border-bottom: 1px solid #e2e8f0;
}

.lock-row:last-child {
    border-bottom: none;
}

.lock-name {
    font-size: 14px;
    font-weight: 600;
}

.lock-entity {
    font-size: 12px;
    color: #64748b;
    margin-top: 4px;
    overflow-wrap: anywhere;
}

.lock-enabled {
    color: #15803d;
    font-size: 12px;
    font-weight: 600;
}

.lock-disabled {
    color: #64748b;
    font-size: 12px;
    font-weight: 500;
}
.lock-live-status {
    font-size: 12px;
    font-weight: 600;
    margin-top: 6px;
    color: #64748b;
}

.live-locked {
    color: #15803d;
}

.live-unlocked,
.live-locking,
.live-unlocking,
.live-open,
.live-opening {
    color: #b45309;
}

.live-unavailable,
.live-jammed {
    color: #dc2626;
}

.live-not_detected,
.live-unknown {
    color: #94a3b8;
}
#property-locks {
    grid-template-columns:
        repeat(auto-fit, minmax(min(100%, 340px), 1fr));
}

#lock-summary {
    grid-template-columns:
        repeat(auto-fit, minmax(min(100%, 160px), 1fr));
}

.lock-suite-card {
    box-sizing: border-box;
}

.lock-row > div:first-child {
    min-width: 0;
    flex: 1;
}

.lock-controls {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 6px;
    flex-shrink: 0;
}

.lock-toggle {
    font-size: 12px;
    padding: 5px 10px;
    margin: 0;
    min-width: 70px;
    border-radius: 5px;
}

.lock-toggle:disabled {
    opacity: 0.35;
    cursor: not-allowed;
}

.battery-good {
    color: #15803d;
}

.battery-low {
    color: #b45309;
}

.battery-critical {
    color: #dc2626;
    font-weight: 700;
}
.management-pin-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
}

.management-pin-row input {
    flex: 1;
    min-width: 100px;
    width: auto;
}

.management-pin-row button {
    margin: 0;
}

.management-building-options {
    display: flex;
    flex-wrap: wrap;
    gap: 24px;
    margin: 16px 0;
    font-weight: 600;
}

#management-door-list {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(min(100%, 260px), 1fr));
    gap: 16px;
}
#management-door-list {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 16px;
}

@media (max-width: 1250px) {
    #management-door-list {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

@media (max-width: 700px) {
    #management-door-list {
        grid-template-columns: minmax(0, 1fr);
    }
}

#management-form input:disabled {
    background: #e9edf2;
    color: #8792a2;
    cursor: not-allowed;
}

#management-message {
    font-size: 14px;
    font-weight: 600;
}

.management-success {
    color: #15803d;
}

.management-error {
    color: #b91c1c;
}

.management-actions {
    display: flex;
    gap: 6px;
    white-space: nowrap;
}

.management-actions button {
    margin: 0;
    padding: 6px 12px;
    font-size: 12px;
}

.management-revoke {
    background: #b91c1c;
    color: white;
}

.management-revoked {
    color: #b91c1c;
    font-weight: 600;
}

.management-pending {
    color: #b45309;
    font-weight: 600;
}
.management-suite {
    border: 1px solid #dbe1e8;
    border-radius: 8px;
    padding: 12px;
    min-width: 0;
    background: white;
}

.management-suite legend {
    font-weight: 600;
    color: #1e3a5f;
}

.management-suite-select {
    display: block;
    font-weight: 600;
    margin-bottom: 12px;
}

.management-door-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
}

.management-door-option,
.management-days label {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 10px;
    border: 1px solid #dbe1e8;
    border-radius: 6px;
    cursor: pointer;
    background: white;
}

.management-door-option:has(input:checked),
.management-days label:has(input:checked) {
    background: #e0efff;
    border-color: #2563eb;
}

.management-door-option input {
    flex-shrink: 0;
}

.management-days {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin: 12px 0;
}

.management-notice {
    color: #64748b;
    font-size: 13px;
}

#management-pilot-card {
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    background: #f8fafc;
    padding: 20px;
    margin-top: 24px;
}

#management-pilot-card h3 {
    margin-top: 0;
}

.management-pilot-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    align-items: start;
}

@media (max-width: 700px) {
    .management-pilot-grid {
        grid-template-columns: minmax(0, 1fr);
    }
}

#management-pilot-select {
    width: 100%;
    box-sizing: border-box;
}

.management-pilot-details {
    display: grid;
    gap: 6px;
    line-height: 1.5;
}

.management-pilot-details p {
    margin: 0;
}

.management-pilot-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 16px;
}

.management-pilot-actions button {
    margin: 0;
}

#management-pilot-pin {
    font-weight: 700;
    font-size: 20px;
    letter-spacing: 4px;
    font-variant-numeric: tabular-nums;
}

#management-pilot-message {
    min-height: 1.3em;
    margin-bottom: 0;
}

#management-schedule-card {
    border: 1px solid #dce3eb;
    border-radius: 10px;
    background: white;
    padding: 20px;
    margin-top: 24px;
}

#management-schedule-card h3 {
    margin: 0 0 12px;
}

.management-schedule-selector {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 12px;
    align-items: end;
    margin-bottom: 12px;
}

.management-schedule-selector select {
    width: 100%;
}

.management-schedule-tables {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin-top: 20px;
}

.management-schedule-scroll {
    max-height: 360px;
    overflow: auto;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
}

.management-schedule-scroll table {
    min-width: 340px;
}

.management-schedule-scroll th {
    position: sticky;
    top: 0;
}

#management-schedule-details[hidden],
#management-schedule-warning[hidden] {
    display: none;
}

@media (max-width: 800px) {
    .management-schedule-tables {
        grid-template-columns: minmax(0, 1fr);
    }
}

@media (max-width: 650px) {
    .management-schedule-selector {
        grid-template-columns: minmax(0, 1fr);
    }
}

#management-pilot-window[hidden],
#management-pilot-pin[hidden],
#management-admin-content[hidden],
#management-access-message[hidden] {
    display: none;
}


/* Guest confirmation email */
#guest-access-email-card .guest-email-envelope {
    border: 1px solid #dce3eb;
    border-radius: 8px;
    padding: 16px;
    background: #f8fafc;
    margin: 12px 0;
}
#guest-access-email-card .guest-email-header {
    margin: 0 0 12px;
    display: grid;
    grid-template-columns: 70px minmax(0, 1fr);
    gap: 6px 12px;
}
#guest-access-email-card .guest-email-header dt {
    font-size: 13px;
    font-weight: 600;
    color: #64748b;
}
#guest-access-email-card .guest-email-header dd {
    margin: 0;
    overflow-wrap: anywhere;
    color: #172d46;
}
#guest-access-email-body,
#guest-access-email-sample-body {
    font: inherit;
    font-size: 14px;
    line-height: 1.6;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    padding: 16px;
    margin: 0;
    background: white;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
}
#guest-access-email-card .guest-email-test-actions {
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
    align-items: flex-end;
}
#guest-access-email-card .guest-email-test-address {
    flex: 1 1 240px;
    min-width: 0;
}
#guest-access-email-card .guest-email-test-address input {
    width: 100%;
}
#guest-access-email-card .guest-email-test {
    border-top: 1px solid #e2e8f0;
    margin-top: 20px;
    padding-top: 16px;
}
#guest-access-email-card button:disabled {
    background: #e2e8f0;
    color: #64748b;
    cursor: not-allowed;
}
#guest-access-email-card details {
    margin-top: 12px;
}
#guest-access-email-card details summary {
    color: #2463a0;
    cursor: pointer;
    margin-bottom: 10px;
}

/* Guest access work area */
#page-guest-access [hidden] {
    display: none !important;
}

.guest-access-card {
    background: white;
    border: 1px solid #dce3eb;
    border-radius: 10px;
    padding: 20px;
    margin: 16px 0;
}

.guest-access-card h3 {
    margin: 0 0 16px;
}

.guest-access-selector {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: end;
    gap: 12px;
}

.guest-access-selector label {
    display: block;
    font-weight: 600;
    margin-bottom: 6px;
}

#guest-access-reservation {
    width: 100%;
}

.guest-access-selector button {
    margin: 0;
}

.guest-access-notice {
    background: #fff7e7;
    border: 1px solid #efd9ad;
    border-radius: 8px;
    color: #80510b;
    padding: 12px 16px;
    margin: 16px 0;
    line-height: 1.5;
}

.guest-access-details {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 18px;
    margin: 0;
}

.guest-access-details dt {
    color: #64748b;
    font-size: 13px;
    margin-bottom: 5px;
}

.guest-access-details dd {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
    overflow-wrap: anywhere;
}

.guest-access-wide {
    grid-column: 1 / -1;
}

.guest-access-summary {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    margin: 18px 0;
}

.guest-access-metric {
    border: 1px solid #dce3eb;
    border-radius: 8px;
    background: #f8fafc;
    padding: 14px;
}

.guest-access-metric strong {
    display: block;
    font-size: 24px;
    margin: 5px 0 0;
    color: #172d46;
}

.guest-access-metric span {
    color: #64748b;
    font-size: 13px;
}

.guest-access-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 16px;
}

.guest-access-actions button {
    margin: 0;
}

.guest-access-table {
    overflow-x: auto;
}

.guest-access-table table {
    min-width: 470px;
}

.guest-access-ok {
    color: #15803d;
    font-weight: 600;
}

.guest-access-warning {
    color: #a15b0a;
    font-weight: 600;
}

.guest-access-muted {
    color: #64748b;
}

#guest-access-message {
    line-height: 1.5;
    margin-bottom: 0;
}

#guest-access-pin-display {
    display: flex;
    align-items: center;
    gap: 12px;
    background: #f0fdf4;
    border: 1px solid #bbdfc3;
    border-radius: 8px;
    padding: 12px;
    margin-top: 12px;
}

#guest-access-pin-value {
    font-weight: 700;
    font-size: 26px;
    letter-spacing: 5px;
    font-variant-numeric: tabular-nums;
}

#guest-access-operation {
    line-height: 1.5;
    font-weight: 600;
    margin: 12px 0 0;
}

.guest-checkout-panel {
    border-top: 1px solid #dce3eb;
    margin-top: 20px;
    padding-top: 16px;
}

.guest-checkout-panel h3,
.guest-checkout-panel p {
    margin: 0 0 8px;
}

#guest-access-cancel:not(:disabled),
#guest-access-remove:not(:disabled) {
    background: #b91c1c;
}


@media (max-width: 650px) {
    .guest-access-selector {
        grid-template-columns: minmax(0, 1fr);
    }
    .guest-access-details {
        grid-template-columns: minmax(0, 1fr);
    }
    .guest-access-summary {
        gap: 6px;
    }
    .guest-access-metric {
        padding: 10px;
    }
    .guest-access-metric strong {
        font-size: 20px;
    }
}

</style>
        </head>
        <body>


<header class="app-header">
    <div class="app-brand">
        <img src="SC_Logo.svg" class="club-logo" alt="">
        <div>
            <h1>Squire Creek Country Club</h1>
            <div class="app-subtitle">
                Golf House Guest Access
            </div>
        </div>
    </div>
    
                <form method="POST" action="logout" class="logout-form">
                    <input type="hidden"
                           name="csrf_token"
                           value="{{CSRF_TOKEN}}">
                    <button type="submit">Log Out</button>
                </form>
            </header>

            <nav id="main-navigation">
                <button type="button" data-page="dashboard">
                    Dashboard
                </button>
                <button type="button" data-page="new-reservation">
                    New Reservation
                </button>
                <button type="button" data-page="reservations">
                    Reservations
                </button>
                <button type="button" data-page="availability">
                    Room Availability
                </button>
                <button type="button" data-page="guest-access">
                    Guest Access
                </button>
                <button type="button" data-page="locks">
                    Lock Management
                </button>
                <button type="button" data-page="management-codes">
                    Management Codes
                </button>
                <button type="button" data-page="administration">
                    Administration
                </button>
            </nav>
            
            <section id="page-dashboard" class="page-section active">
                <h2>Property Overview</h2>
                <p>Welcome to Guest Access Manager.</p>

                <h3>Property Configuration</h3>

                <div id="configuration-summary" class="stats-grid">
                     Loading configuration...
                </div>
            </section>

            <section id="page-new-reservation" class="page-section">
                <h2 id="reservation-heading">New Guest Reservation</h2>

                <form id="reservation-form" method="POST" action="save-reservation">

                    <input type="hidden" name="reservation_id" id="reservation-id" value="">
                    <input type="hidden" name="csrf_token" value="{{CSRF_TOKEN}}">

                    <h3>Guest Information</h3>

                    <div class="reservation-grid">
                        <div class="form-field">
                            <label>Guest Name</label>
                            <input type="text" name="guest_name" required>
                        </div>

                        <div class="form-field">
                            <label>Guest Email</label>
                            <input type="email" name="guest_email" required>
                        </div>

                        <div class="form-field">
                            <label>Reservation Number</label>
                            <input type="text" name="reservation_number" required>
                        </div>
                    </div>

                    <h3>Stay Details</h3>

                    <div class="reservation-grid">
                        <div class="form-field">
                            <label>Check-in Date and Time</label>
                            <input type="datetime-local" name="checkin" id="checkin" required>
                        </div>

                        <div class="form-field">
                            <label>Checkout Date and Time</label>
                            <input type="datetime-local" name="checkout" required>
                        </div>
                    </div>

                    <h3>Room Assignment</h3>
                    <p>Select one or more rooms for this reservation.</p>

                    <div id="room-selection">


        <label>
            <input type="checkbox" id="select-all-rooms">
            Select Entire Property
        </label>
   
        <div id="suite-room-list">
            Loading rooms...
        </div>
    
        <p>
            Rooms selected:
            <strong id="selected-room-count">0</strong>
            of 32
        </p>

        <button type="button" id="clear-room-selection">
            Clear Selection
        </button>

    </div>

    <button type="submit" id="reservation-submit">Save Reservation</button>
    <button type="button" id="reservation-reset" class="secondary-button">
        Clear Form
    </button>
<p id="reservation-message">Enter reservation details and click Save Reservation.</p>
</form>
            </section>

<script>
    function setDefaultReservationDates() {
        const checkin = document.getElementById("checkin");
        const date = new Date();

        const year = date.getFullYear();
        const month = String(date.getMonth() + 1).padStart(2, "0");
        const day = String(date.getDate()).padStart(2, "0");

        checkin.value = `${year}-${month}-${day}T14:30`;

        const checkout = document.querySelector('input[name="checkout"]');
        const nextDay = new Date(date);
        nextDay.setDate(nextDay.getDate() + 1);

        const checkoutYear = nextDay.getFullYear();
        const checkoutMonth = String(nextDay.getMonth() + 1).padStart(2, "0");
        const checkoutDay = String(nextDay.getDate()).padStart(2, "0");

        checkout.value = `${checkoutYear}-${checkoutMonth}-${checkoutDay}T11:30`;
    }

    setDefaultReservationDates();
</script>


<script>
fetch("rooms")
    .then(response => {
        if (!response.ok) {
            throw new Error("Unable to retrieve rooms");
        }
        return response.json();
    })
    .then(data => {
        const container =
            document.getElementById("suite-room-list");

        container.replaceChildren();

        const suites = {};

        data.rooms.forEach(room => {
            if (!suites[room.suite_id]) {
                suites[room.suite_id] = [];
            }

            suites[room.suite_id].push(room);
        });

        Object.entries(suites).forEach(([suite, rooms]) => {
            const group = document.createElement("fieldset");

            const legend = document.createElement("legend");
            legend.textContent = "Suite " + suite;

group.appendChild(legend);

const suiteLabel = document.createElement("label");
suiteLabel.style.marginRight = "20px";
suiteLabel.style.fontWeight = "bold";

const suiteCheckbox = document.createElement("input");
suiteCheckbox.type = "checkbox";
suiteCheckbox.className = "suite-checkbox";

suiteCheckbox.addEventListener("change", () => {
    group.querySelectorAll(".room-checkbox")
        .forEach(checkbox => {
            checkbox.checked = suiteCheckbox.checked;
        });

    updateRoomSelection();
});

suiteLabel.appendChild(suiteCheckbox);
suiteLabel.appendChild(
    document.createTextNode(" Select Entire Suite")
);


            suiteLabel.className = "suite-select";
            group.appendChild(suiteLabel);

            const roomGrid = document.createElement("div");
            roomGrid.className = "suite-room-grid";

            rooms.forEach(room => {
                const label = document.createElement("label");
                label.className = "room-option";

                const checkbox = document.createElement("input");
                checkbox.type = "checkbox";
                checkbox.name = "rooms";
                checkbox.value = room.room_id;
                checkbox.className = "room-checkbox";
                checkbox.addEventListener("change", updateRoomSelection);

                label.appendChild(checkbox);
                label.appendChild(document.createTextNode(
                    " Room " + room.room_number
                ));

                roomGrid.appendChild(label);
            });

            group.appendChild(roomGrid);
            container.appendChild(group);

        });
    })
    .catch(error => {
        document.getElementById("suite-room-list")
            .textContent = error.message;
    });
</script>



            <section id="page-availability" class="page-section">
                <h2>Room Availability</h2>

                <div id="configured-rooms">
                    Loading rooms...
                </div>
            </section>

<script>

function updateRoomSelection() {
    const rooms = document.querySelectorAll(".room-checkbox");
    const selected = document.querySelectorAll(
        ".room-checkbox:checked"
    );

    document.getElementById("selected-room-count")
        .textContent = selected.length;

    document.querySelectorAll(".suite-checkbox")
        .forEach(checkbox => {
            const group = checkbox.closest("fieldset");

            const total = group.querySelectorAll(
                ".room-checkbox"
            ).length;

            const checked = group.querySelectorAll(
                ".room-checkbox:checked"
            ).length;

            checkbox.checked = total > 0 && checked === total;
            checkbox.indeterminate = checked > 0 && checked < total;
        });

    const selectAll = document.getElementById("select-all-rooms");

    selectAll.checked =
        rooms.length > 0 && selected.length === rooms.length;

    selectAll.indeterminate =
        selected.length > 0 && selected.length < rooms.length;
}

document.getElementById("select-all-rooms")
    .addEventListener("change", event => {
        document.querySelectorAll(".room-checkbox")
            .forEach(checkbox => {
                checkbox.checked = event.target.checked;
            });

        updateRoomSelection();
    });

document.getElementById("clear-room-selection")
    .addEventListener("click", () => {
        document.querySelectorAll(".room-checkbox")
            .forEach(checkbox => {
                checkbox.checked = false;
            });

        updateRoomSelection();
    });



fetch("rooms")
    .then(response => {
        if (!response.ok) {
            throw new Error("HTTP " + response.status);
        }
        return response.json();
    })
    .then(data => {
        const container =
            document.getElementById("configured-rooms");

        container.replaceChildren();

        const suites = {};

        data.rooms.forEach(room => {
            if (!suites[room.suite_id]) {
                suites[room.suite_id] = [];
            }

            suites[room.suite_id].push(room.room_id);
        });

        Object.entries(suites).forEach(([suite, rooms]) => {
            const line = document.createElement("p");
            line.textContent = suite + ": " + rooms.join(", ");
            container.appendChild(line);
        });
    })
    .catch(error => {
        document.getElementById("configured-rooms")
            .textContent = "Unable to load rooms: " + error.message;
    });
</script>

<script>
fetch("configuration-summary")
    .then(response => {
        if (!response.ok) {
            throw new Error("HTTP " + response.status);
        }
        return response.json();
    })
    .then(data => {
        const container = document.getElementById(
            "configuration-summary"
        );

        container.replaceChildren();

        const statistics = [
            ["Suites", data.suites],
            ["Guest Rooms", data.rooms],
            ["Configured Locks", data.doors],
            ["Enabled Locks", data.enabled_doors]
        ];

        statistics.forEach(([label, value]) => {
            const card = document.createElement("div");
            card.className = "stat-card";

            const heading = document.createElement("div");
            heading.className = "stat-label";
            heading.textContent = label;

            const number = document.createElement("div");
            number.className = "stat-value";
            number.textContent = value ?? "Unavailable";

            card.appendChild(heading);
            card.appendChild(number);
            container.appendChild(card);
        });
    })
    .catch(error => {
        document.getElementById("configuration-summary")
            .textContent = "Unable to load: " + error.message;
    });
</script>

            <section id="page-reservations" class="page-section">
                <h2>Saved Reservations</h2>

                <label style="display: inline-flex;
                              align-items: center;
                              gap: 8px;
                              margin-bottom: 16px;
                              cursor: pointer;">
                    <input type="checkbox" id="show-cancelled">
                    Show Cancelled Reservations
                </label>

                <div id="saved-reservations">Loading reservations...</div>            </section>

<script>
function formatReservationDate(value) {
    if (!value) return "";

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return value;
    }

    return date.toLocaleString("en-US", {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "numeric",
        minute: "2-digit",
        hour12: true
    });
}
function loadSavedReservations() {
return fetch("reservations", {cache: "no-store"})
    .then(response => {
        if (!response.ok) {
            throw new Error("Request failed");
        }
        return response.json();
    })
    .then(data => {
        const container = document.getElementById("saved-reservations");
        container.replaceChildren();

        if (!data.reservations || data.reservations.length === 0) {
            container.textContent = "No saved reservations.";
            return;
        }

        const table = document.createElement("table");
        table.style.width = "100%";
        table.style.borderCollapse = "collapse";
        table.setAttribute("border", "1");
        table.setAttribute("cellpadding", "8");

        const headers = [
            "Reservation", "Guest Name", "Email",
            "Rooms", "Locks", "Check-in", "Checkout", "Status",
            "Actions"
        ];

        const headerRow = table.insertRow();

        headers.forEach(header => {
            const cell = document.createElement("th");
            cell.textContent = header;
            headerRow.appendChild(cell);
        });

        const nowParts = new Intl.DateTimeFormat("en-US", {
            timeZone: "America/Chicago",
            year: "numeric",
            month: "2-digit",
            day: "2-digit",
            hour: "2-digit",
            minute: "2-digit",
            hourCycle: "h23"
        }).formatToParts(new Date());

        const parts = Object.fromEntries(
            nowParts.map(part => [part.type, part.value])
        );

        const now = `${parts.year}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}`;

        function reservationGroup(reservation) {
            if (reservation.status === "Cancelled") return 3;
            if (reservation.status === "Completed") return 2;
            if (reservation.checkout <= now) return 2;
            if (reservation.checkin > now) return 1;
            return 0;
        }

        const sortedReservations = [...data.reservations].sort((a, b) => {
            const groupA = reservationGroup(a);
            const groupB = reservationGroup(b);

            if (groupA !== groupB) {
                return groupA - groupB;
            }

            if (groupA >= 2) {
                return b.checkin.localeCompare(a.checkin);
            }

            return a.checkin.localeCompare(b.checkin);
        });

        sortedReservations.forEach(reservation => {
            const row = table.insertRow();
            if (reservation.status === "Cancelled") {
                row.classList.add("cancelled-reservation");
                row.hidden = !document.getElementById(
                    "show-cancelled"
                ).checked;
            }
            const values = [
                reservation.reservation_number,
                reservation.guest_name,
                reservation.guest_email,
                reservation.rooms && reservation.rooms.length
                    ? reservation.rooms.join(", ")
                    : (reservation.room || "Unassigned"),
                reservation.door_count ?? 0,
                formatReservationDate(reservation.checkin),
                formatReservationDate(reservation.checkout),
                reservation.status
            ];
            values.forEach((value, index) => {
                const cell = row.insertCell();

                if (index === 5 || index === 6) {
                    const dateValue = index === 5
                        ? reservation.checkin
                        : reservation.checkout;

                    const date = new Date(dateValue);

                    if (!dateValue || Number.isNaN(date.getTime())) {
                        cell.textContent = dateValue ?? "";
                        return;
                    }

                    const dateLine = document.createElement("div");
                    dateLine.className = "reservation-date";
                    dateLine.textContent = date.toLocaleDateString("en-US", {
                        month: "short",
                        day: "numeric",
                        year: "numeric"
                    });

                    const timeLine = document.createElement("div");
                    timeLine.className = "reservation-time";
                    timeLine.textContent = date.toLocaleTimeString("en-US", {
                        hour: "numeric",
                        minute: "2-digit",
                        hour12: true
                    });

                    cell.appendChild(dateLine);
                    cell.appendChild(timeLine);
                } else {
                    cell.textContent = value ?? "";

                    if (index === 7) {
                        cell.classList.add(
                            "status-" + reservation.status.toLowerCase()
                        );
                    }
                }
            });            const actions = row.insertCell();

            if (reservation.status !== "Pending") {
                actions.textContent = "—";
                actions.style.color = "#94a3b8";
                return;
            }            const editButton = document.createElement("button");
            editButton.textContent = "Edit";
            editButton.type = "button";
            editButton.className = "reservation-edit";
            
            editButton.disabled = reservation.status !== "Pending";

            editButton.addEventListener("click", () => {
                 if (!document.querySelector(".room-checkbox")) {
                    alert("Room configuration is not loaded yet. Please try again.");
                    return;
                }
                const form = document.getElementById("reservation-form");

                document.getElementById("reservation-id").value =
                    reservation.id;

                const fields = [
                    "reservation_number",
                    "guest_name",
                    "guest_email",
                    "checkin",
                    "checkout"
                ];
                
                fields.forEach(name => {
                    form.elements.namedItem(name).value =
                        reservation[name] ?? "";
                });
                
                const assignedRooms = reservation.rooms || [];

                document.querySelectorAll(".room-checkbox").forEach(checkbox => {
                    checkbox.checked = assignedRooms.includes(checkbox.value);
                });

                updateRoomSelection();

                form.action = "update-reservation";

                document.getElementById("reservation-heading").textContent =
                    "Edit Guest Reservation";

                document.getElementById("reservation-reset").textContent =
                    "Cancel Editing";

                document.getElementById("reservation-message").textContent =
                    "Modify the reservation details and click Update Reservation.";

                document.getElementById("reservation-submit").textContent =
                    "Update Reservation";


                showPage("new-reservation");

                form.scrollIntoView({ behavior: "smooth" });
            });


            const cancelButton = document.createElement("button");
            cancelButton.textContent = "Cancel";
            cancelButton.type = "button";
            cancelButton.className = "reservation-cancel";
            
            cancelButton.disabled = reservation.status !== "Pending";

            cancelButton.addEventListener("click", () => {
                if (!confirm(
                    "Cancel reservation " +
                    reservation.reservation_number + "?"
                )) {
                    return;
                }

            const form = document.createElement("form");
            form.method = "POST";
            form.action = "cancel-reservation";

            const fields = {
                reservation_id: reservation.id,
                csrf_token: "{{CSRF_TOKEN}}"
            };

            Object.entries(fields).forEach(([name, value]) => {
                const input = document.createElement("input");
                input.type = "hidden";
                input.name = name;
                input.value = value;
                form.appendChild(input);
            });
        
            document.body.appendChild(form);
            form.submit();
        });
            const buttonGroup = document.createElement("div");
            buttonGroup.style.display = "flex";
            buttonGroup.style.alignItems = "center";
            buttonGroup.style.justifyContent = "center";
            buttonGroup.style.gap = "4px";
            buttonGroup.style.flexWrap = "nowrap";

            buttonGroup.appendChild(editButton);
            buttonGroup.appendChild(cancelButton);

            actions.appendChild(buttonGroup);        });

        container.appendChild(table);
        document.getElementById("show-cancelled").onchange = function() {
            container.querySelectorAll(".cancelled-reservation")
                .forEach(row => {
                    row.hidden = !this.checked;
                });
        };
    })
    .catch(() => {
        document.getElementById("saved-reservations").textContent =
            "Unable to load saved reservations.";
    });
}
loadSavedReservations();
</script>

            <section id="page-locks" class="page-section">
                <h2>Lock Management</h2>

                <p>Manage configured locks and monitor
                    Home Assistant connectivity.</p>

                <div id="lock-summary" class="stats-grid">
                    Loading lock summary...
                </div>

                <h3>Property Locks</h3>

                <div id="property-locks">
                    Loading configured locks...
                </div>

                <details style="margin-top: 24px;">
                    <summary>Test Lock Diagnostics — A101 Main</summary>

                    <p>Connection: Home Assistant</p>

                    <p>
                        Lock status:
                        <strong id="a101-state">Checking...</strong>
                    </p>

                    <h3>A101 Programmed Codes</h3>

                    <ul id="a101-codes-list">
                        <li>Loading...</li>
                    </ul>
                </details>
            </section>
<script>
fetch("a101-codes")
  .then(response => {
    if (!response.ok) throw new Error("Request failed");
    return response.json();
  })
  .then(data => {
    const list = document.getElementById("a101-codes-list");
    list.replaceChildren();

    if (!data.codes || data.codes.length === 0) {
      const item = document.createElement("li");
      item.textContent = "No codes found";
      list.appendChild(item);
      return;
    }

    data.codes.forEach(code => {
      const item = document.createElement("li");
      item.textContent = `${code.name || "Unnamed"} (${code.id})`;
      list.appendChild(item);
    });
  })
  .catch(() => {
    const list = document.getElementById("a101-codes-list");
    list.textContent = "Unable to load codes";
  });
</script>
<script>
fetch("a101-status")
  .then(response => response.json())
  .then(data => {
    document.getElementById("a101-state").textContent = data.state || "Unknown";
  })
  .catch(() => {
    document.getElementById("a101-state").textContent = "Unavailable";
  });
</script>            

            <section id="page-guest-access" class="page-section">
                <h2>Guest Access Management</h2>

                <div id="guest-access-notice" class="guest-access-notice">
                    <strong>Preview mode.</strong>
                    Review reservation schedules and assigned locks.
                    Live guest PIN programming is disabled until physical
                    keypad and multi-lock testing are complete.
                </div>

                <div class="guest-access-card">
                    <div class="guest-access-selector">
                        <div>
                            <label for="guest-access-reservation">Reservation</label>
                            <select id="guest-access-reservation" disabled>
                                <option value="">Select a reservation</option>
                            </select>
                        </div>
                        <button type="button" id="guest-access-refresh">Refresh Status</button>
                    </div>
                    <p id="guest-access-message" role="status" aria-live="polite">
                        Select a reservation to view its access plan.
                    </p>
                </div>

                <div id="guest-access-detail-panel" hidden>
                    <div class="guest-access-card">
                        <h3>Reservation &amp; Access Window</h3>
                        <dl class="guest-access-details">
                            <div>
                                <dt>Guest</dt>
                                <dd id="guest-access-name"></dd>
                            </div>
                            <div>
                                <dt>Reservation Status</dt>
                                <dd id="guest-access-state"></dd>
                            </div>
                            <div>
                                <dt>Access Starts (Central Time)</dt>
                                <dd id="guest-access-start"></dd>
                            </div>
                            <div>
                                <dt>Access Ends (Central Time)</dt>
                                <dd id="guest-access-end"></dd>
                            </div>
                            <div class="guest-access-wide">
                                <dt>Reserved Rooms</dt>
                                <dd id="guest-access-rooms"></dd>
                            </div>
                        </dl>
                        <div class="guest-access-summary">
                            <div class="guest-access-metric">
                                <span>Assigned Locks</span>
                                <strong id="guest-access-door-count">0</strong>
                            </div>
                            <div class="guest-access-metric">
                                <span>Enabled Locks</span>
                                <strong id="guest-access-enabled-count">0</strong>
                            </div>
                            <div class="guest-access-metric">
                                <span>Verified Programming</span>
                                <strong id="guest-access-verified-count">0</strong>
                            </div>
                        </div>

                        <h3>Guest PIN</h3>
                        <p id="guest-access-pin-status" class="guest-access-muted">
                            PIN not available in preview mode.
                        </p>
                        <p>One four-digit PIN for all assigned doors.
                            The PIN may be programmed ahead of arrival, with access
                            limited to the reservation dates and times.</p>
                        <div id="guest-access-pin-display" hidden>
                            <span id="guest-access-pin-value"></span>
                            <button type="button" class="secondary-button" id="guest-access-hide-pin">Hide PIN</button>
                        </div>
                        <div class="guest-access-actions">
                            <button type="button" id="guest-access-program" disabled>Program Guest PIN</button>
                            <button type="button" id="guest-access-reveal" disabled>Show Guest PIN</button>
                            <button type="button" id="guest-access-remove" disabled>Remove Guest Access</button>
                            <button type="button" id="guest-access-cancel" disabled hidden>Cancel &amp; Remove</button>
                            <button type="button" id="guest-access-complete" disabled hidden>Complete Checkout</button>
                        </div>
                        <p id="guest-access-operation" role="status" aria-live="polite" hidden></p>

                        <div class="guest-checkout-panel">
                            <h3>Automatic Checkout Cleanup</h3>
                            <p id="guest-access-checkout-mode" class="guest-access-muted"></p>
                            <p id="guest-access-checkout-status" role="status"></p>
                            <p id="guest-access-checkout-retry" class="guest-access-muted" hidden></p>
                        </div>
                    </div>

                    <div class="guest-access-card" id="guest-access-email-card">
                        <h3>Guest Confirmation Email</h3>
                        <p id="guest-access-email-status" role="status" class="guest-access-muted">
                            Loading saved reservation details...
                        </p>
                        <div id="guest-access-email-preview" hidden>
                            <div class="guest-email-envelope">
                                <dl class="guest-email-header">
                                    <dt>To</dt>
                                    <dd id="guest-access-email-recipient"></dd>
                                    <dt>Subject</dt>
                                    <dd id="guest-access-email-subject"></dd>
                                </dl>
                                <pre id="guest-access-email-body"></pre>
                            </div>
                            <div class="guest-access-actions">
                                <button type="button" disabled id="guest-access-email-send">
                                    Send Guest Email
                                </button>
                                <label>
                                    <input type="checkbox" disabled
                                        id="guest-access-email-auto">
                                    Send automatically after verified PIN programming
                                </label>
                            </div>
                            <p class="guest-access-muted">
                                Live email delivery is not connected. The guest's real PIN
                                will be included only after every assigned lock is verified.
                            </p>
                            <div class="guest-email-test">
                                <h3>Try a Sample Email</h3>
                                <p class="guest-access-muted">
                                    Opens a draft in your default email app with a fictional
                                    reservation, addressed only to the email you enter.
                                </p>
                                <div class="guest-email-test-actions">
                                    <div class="guest-email-test-address">
                                        <label for="guest-access-email-test-address">Your test email address</label>
                                        <input type="email" id="guest-access-email-test-address"
                                            maxlength="254" autocomplete="email"
                                            placeholder="your email address" required>
                                    </div>
                                    <button type="button" id="guest-access-email-test-open">Open Test Draft</button>
                                </div>
                                <p id="guest-access-email-test-message" role="status" aria-live="polite"></p>
                                <details id="guest-access-email-sample-details">
                                    <summary>View sample email text</summary>
                                    <p><strong>Subject:</strong> <span id="guest-access-email-sample-subject"></span></p>
                                    <pre id="guest-access-email-sample-body"></pre>
                                </details>
                            </div>
                        </div>
                    </div>

                    <div class="guest-access-card">
                        <h3>Assigned Locks</h3>
                        <p class="guest-access-muted">
                            Shared suite doors are listed once. Enabled status is
                            the saved lock configuration, not a live connectivity check.
                        </p>
                        <div class="guest-access-table">
                            <table>
                                <thead>
                                    <tr>
                                        <th scope="col">Door</th>
                                        <th scope="col">Configuration</th>
                                        <th scope="col">Programming Status</th>
                                        <th scope="col">Verification</th>
                                    </tr>
                                </thead>
                                <tbody id="guest-access-door-list"></tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </section>
<script>
let guestAccessReservations = [];
let guestAccessRequest = 0;
let guestAccessListRequest = 0;
let guestAccessCurrentPlan = null;
let guestAccessPollTimer = null;
let guestAccessPinTimer = null;
let guestAccessPendingReveal = null;
let guestAccessSubmitting = false;
let guestAccessActionSequence = 0;
const guestAccessActions = ["program", "reveal", "remove", "cancel", "complete"];

function guestAccessElement(id) {
    return document.getElementById("guest-access-" + id);
}

function guestAccessPageActive() {
    return document.getElementById("page-guest-access").classList.contains("active");
}

function hideGuestAccessPin() {
    clearTimeout(guestAccessPinTimer);
    guestAccessElement("pin-value").textContent = "";
    guestAccessElement("pin-display").hidden = true;
}

function stopGuestAccessView() {
    ++guestAccessRequest;
    ++guestAccessListRequest;
    ++guestAccessActionSequence;
    clearTimeout(guestAccessPollTimer);
    guestAccessPendingReveal = null;
    guestAccessSubmitting = false;
    guestAccessCurrentPlan = null;
    renderGuestEmailPreview(null);
    hideGuestAccessPin();
}

function setGuestAccessButtons(plan) {
    const busy = !plan || plan.busy || guestAccessSubmitting;
    const permissions = plan ? {
        program: plan.can_program,
        reveal: plan.can_reveal,
        remove: plan.can_remove,
        cancel: plan.can_remove,
        complete: plan.can_remove && plan.expired
    } : {};
    for (const action of guestAccessActions) {
        guestAccessElement(action).disabled = busy || !permissions[action];
    }
    guestAccessElement("cancel").hidden = !plan || !plan.can_remove;
    guestAccessElement("complete").hidden = !plan || !plan.can_remove || !plan.expired;
}

function setGuestAccessOperation(message, state = "") {
    const line = guestAccessElement("operation");
    line.textContent = message;
    line.hidden = !message;
    line.className = state === "Succeeded" ? "guest-access-ok" :
        (state === "Failed" ? "guest-access-warning" : "guest-access-muted");
}

async function guestAccessPost(endpoint, fields) {
    const body = new URLSearchParams({...fields, csrf_token: "{{CSRF_TOKEN}}"});
    const response = await fetch(endpoint, {
        method: "POST",
        headers: {"Content-Type": "application/x-www-form-urlencoded"},
        body, cache: "no-store"
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.success) {
        throw new Error(result.error || "Request failed; refresh status before retrying.");
    }
    return result;
}

async function claimGuestAccessPin(plan, request) {
    const pending = guestAccessPendingReveal;
    if (document.hidden || !pending || !plan.job || plan.job.job_id !== pending.job_id ||
        plan.reservation_id !== pending.reservation_id ||
        plan.job.state === "Running") return;
    guestAccessPendingReveal = null;
    if (plan.job.state !== "Succeeded") return;
    if (!plan.job.pin_ready) {
        setGuestAccessOperation("PIN verification expired or unavailable. Select Show Guest PIN again.", "Failed");
        return;
    }
    try {
        const result = await guestAccessPost("guest-access-claim-pin", {
            reservation_id: String(plan.reservation_id),
            job_id: pending.job_id
        });
        if (request !== guestAccessRequest || !guestAccessPageActive() || document.hidden) return;
        if (!/^[0-9]{4}$/.test(result.pin)) throw new Error("PIN result could not be verified.");
        guestAccessElement("pin-value").textContent = result.pin;
        guestAccessElement("pin-display").hidden = false;
        guestAccessPinTimer = setTimeout(hideGuestAccessPin, 30000);
    } catch (error) {
        if (request === guestAccessRequest && guestAccessPageActive()) {
            setGuestAccessOperation(error.message, "Failed");
        }
    }
}

async function startGuestAccessAction(action) {
    const plan = guestAccessCurrentPlan;
    if (!plan || guestAccessElement(action).disabled || guestAccessSubmitting) return;
    const confirmations = {
        program: "Program one guest PIN on all " + plan.door_count + " assigned locks? " +
            formatGuestAccessTime(plan.start) + " through " + formatGuestAccessTime(plan.end),
        reveal: "Verify every assigned lock and display the guest PIN?",
        remove: "Remove guest access from every assigned lock? The reservation will return to Pending.",
        cancel: "Cancel this reservation and remove guest access from every assigned lock?",
        complete: "Complete checkout and verify removal of the expired guest PIN?"
    };
    if (!confirm(plan.reservation_number + ": " + confirmations[action])) return;
    hideGuestAccessPin();
    guestAccessPendingReveal = null;
    const actionSequence = ++guestAccessActionSequence;
    guestAccessSubmitting = true;
    setGuestAccessButtons(plan);
    setGuestAccessOperation("Starting guest access operation...");
    try {
        const result = await guestAccessPost("guest-access-action", {
            reservation_id: String(plan.reservation_id),
            action,
            revision: plan.revision,
            confirm: "1"
        });
        if (actionSequence !== guestAccessActionSequence || !guestAccessPageActive()) return;
        if (action === "reveal" && String(plan.reservation_id) === guestAccessElement("reservation").value) {
            guestAccessPendingReveal = {job_id: result.job_id, reservation_id: plan.reservation_id};
        }
        guestAccessSubmitting = false;
        await loadGuestAccessPlan(true);
    } catch (error) {
        if (actionSequence !== guestAccessActionSequence || !guestAccessPageActive()) return;
        guestAccessSubmitting = false;
        setGuestAccessOperation(error.message, "Failed");
        setGuestAccessButtons(null);
        guestAccessElement("message").textContent = "Refresh status before trying another operation.";
    }
}

function formatGuestAccessTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "Invalid schedule";
    return new Intl.DateTimeFormat("en-US", {
        timeZone: "America/Chicago",
        month: "short", day: "numeric", year: "numeric",
        hour: "numeric", minute: "2-digit", hour12: true,
        timeZoneName: "short"
    }).format(date);
}

function guestAccessLocalNow() {
    const parts = Object.fromEntries(
        new Intl.DateTimeFormat("en-US", {
            timeZone: "America/Chicago",
            year: "numeric", month: "2-digit", day: "2-digit",
            hour: "2-digit", minute: "2-digit", hourCycle: "h23"
        }).formatToParts(new Date()).map(part => [part.type, part.value])
    );
    return `${parts.year}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}`;
}

function guestAccessReservationGroup(reservation, now) {
    if (reservation.status === "Cancelled") return 3;
    if (reservation.status === "Completed" || reservation.checkout <= now) return 2;
    return reservation.checkin > now ? 1 : 0;
}

// Stored reservation times have no offset: display them as entered rather
// than interpreting them in the front-desk browser's local timezone.
function guestAccessOptionDate(value) {
    if (!value) return "";
    const date = new Date(value + "Z");
    if (Number.isNaN(date.getTime())) return value;
    return new Intl.DateTimeFormat("en-US", {
        timeZone: "UTC", month: "short", day: "numeric", year: "numeric"
    }).format(date);
}

function guestAccessDoorName(id) {
    const parts = String(id).split("_");
    if (parts[1] === "main") return parts[0] + " Main";
    if (parts.length >= 2 && /^[1-4]$/.test(parts[1])) {
        return parts[0] + " Room " + parts[1] +
            (parts[2] === "out" ? " Outside" : "");
    }
    return String(id).replace(/_/g, " ");
}

function renderGuestEmailPreview(email) {
    const preview = guestAccessElement("email-preview");
    const status = guestAccessElement("email-status");
    const ready = Boolean(email && email.available);
    preview.hidden = !ready;
    status.textContent = email?.message || "Email preview unavailable";
    status.className = ready && email.recipient_valid
        ? "guest-access-muted" : "guest-access-warning";
    guestAccessElement("email-recipient").textContent = ready
        ? (email.to || "No valid guest email address") : "";
    guestAccessElement("email-subject").textContent = ready ? email.subject : "";
    guestAccessElement("email-body").textContent = ready ? email.body : "";
    const example = ready ? email.sample : null;
    guestAccessElement("email-sample-subject").textContent = example?.subject || "";
    guestAccessElement("email-sample-body").textContent = example?.body || "";
    guestAccessElement("email-test-open").disabled = !example;
}

function openGuestEmailTestDraft() {
    const sample = guestAccessCurrentPlan?.email?.sample;
    const address = guestAccessElement("email-test-address");
    const feedback = guestAccessElement("email-test-message");
    if (!sample || !address.reportValidity()) return;
    const recipient = address.value.trim();
    if (/[,;]/.test(recipient) || Array.from(recipient).some(c => c.charCodeAt(0) < 32)) {
        feedback.textContent = "Enter only your own single test email address.";
        feedback.className = "guest-access-warning";
        return;
    }
    if (!confirm("Open a fictional test email addressed to " + recipient + "?")) return;
    const link = document.createElement("a");
    link.href = "mailto:" + encodeURIComponent(recipient).replace(/%40/g, "@") +
        "?subject=" + encodeURIComponent(sample.subject) +
        "&body=" + encodeURIComponent(sample.body);
    document.body.appendChild(link);
    link.click();
    link.remove();
    feedback.textContent = "Draft requested; review and send it in your email app. Nothing has been sent by Guest Access Manager.";
    feedback.className = "guest-access-muted";
}

function renderGuestAccessPlan(reservation, plan) {
    guestAccessElement("name").textContent = reservation.guest_name;
    guestAccessElement("state").textContent = plan.status;
    guestAccessElement("start").textContent = formatGuestAccessTime(plan.start);
    guestAccessElement("end").textContent = formatGuestAccessTime(plan.end);
    guestAccessElement("rooms").textContent =
        reservation.rooms && reservation.rooms.length
            ? reservation.rooms.join(", ") : (reservation.room || "Unassigned");
    guestAccessElement("door-count").textContent = plan.door_count;
    guestAccessElement("enabled-count").textContent =
        plan.doors.filter(door => door.enabled && door.entity_id).length;
    guestAccessElement("verified-count").textContent =
        plan.verified_door_count + " / " + plan.door_count;

    let readiness;
    if (plan.status === "Cancelled" || plan.status === "Completed") {
        readiness = "Reservation closed. Do not issue a PIN.";
    } else if (plan.expired) {
        readiness = "Access window has ended. Do not issue a PIN.";
    } else if (plan.status === "Review" || plan.status === "Removing") {
        readiness = "Access requires review or removal. Do not issue a PIN.";
    } else if (plan.status === "Preparing") {
        readiness = "Programming in progress. Do not issue a PIN.";
    } else if (!plan.door_count) {
        readiness = "No assigned locks. Review this reservation.";
    } else if (!plan.all_doors_configured_and_enabled) {
        readiness = plan.unavailable_doors.length +
            " assigned lock(s) not enabled or configured. All assigned locks are required.";
    } else if (!plan.live_programming_enabled) {
        readiness = "All assigned locks are enabled. Live programming remains disabled.";
    } else if (plan.can_reveal) {
        readiness = "All assigned locks were verified. Reverify to show the guest PIN.";
    } else if (plan.can_program) {
        readiness = "Ready to program the scheduled guest PIN.";
    } else {
        readiness = "Refresh access status before issuing a PIN.";
    }
    guestAccessElement("pin-status").textContent = readiness;
    const notice = guestAccessElement("notice");
    notice.hidden = plan.live_programming_enabled;
    guestAccessCurrentPlan = plan;
    renderGuestEmailPreview(plan.email);
    setGuestAccessButtons(plan);
    if (!plan.can_reveal || plan.busy) hideGuestAccessPin();

    const cleanup = plan.checkout_cleanup;
    if (cleanup) {
        guestAccessElement("checkout-mode").textContent = cleanup.automation_enabled
            ? "Enabled — removes expired guest codes after checkout."
            : "Disabled during pilot testing. No automatic lock commands will run.";
        const status = guestAccessElement("checkout-status");
        status.textContent = cleanup.state + " — " + cleanup.message;
        status.className = cleanup.state === "Complete" ? "guest-access-ok" :
            (["Review", "Retry"].includes(cleanup.state) ? "guest-access-warning" : "");
        const retry = guestAccessElement("checkout-retry");
        const parts = [];
        if (cleanup.attempt_count) {
            parts.push("Attempts: " + cleanup.attempt_count + " of " + cleanup.max_attempts);
        }
        if (cleanup.next_attempt_at) {
            parts.push("Next retry: " +
                formatGuestAccessTime(new Date(cleanup.next_attempt_at * 1000).toISOString()));
        }
        retry.textContent = parts.join(" — ");
        retry.hidden = !parts.length;
    }

    const job = plan.job;
    if (job && (job.state === "Running" || job.state === "Failed" || job.state === "Succeeded")) {
        setGuestAccessOperation(job.message, job.state);
    } else if (plan.busy) {
        setGuestAccessOperation("Another reservation has a lock operation in progress.");
    } else {
        setGuestAccessOperation("");
    }
    if (plan.busy && plan.busy_reservation_id !== plan.reservation_id) {
        setGuestAccessOperation("Another reservation has a lock operation in progress.");
    }
    reservation.status = plan.status;
    const selectedOption = guestAccessElement("reservation").selectedOptions[0];
    if (selectedOption) selectedOption.textContent = reservation.reservation_number + " — " +
        reservation.guest_name + " — " +
        guestAccessOptionDate(reservation.checkin) + " (" + reservation.status + ")";

    const rows = guestAccessElement("door-list");
    rows.replaceChildren();
    for (const door of plan.doors) {
        const row = rows.insertRow();
        row.insertCell().textContent = guestAccessDoorName(door.door_id);
        const config = row.insertCell();
        config.textContent = !door.entity_id ? "Not configured" :
            (door.enabled ? "Enabled" : "Not enabled");
        config.className = door.enabled && door.entity_id
            ? "guest-access-ok" : "guest-access-warning";
        const status = row.insertCell();
        status.textContent = door.programming_status === "Pending"
            ? "Not programmed" : (door.programming_status || "Unknown");
        if (["Uncertain", "Failed", "Programming", "Removing"].includes(door.programming_status)) {
            status.className = "guest-access-warning";
        }
        const verified = row.insertCell();
        verified.textContent = door.verified
            ? "Previously verified" :
            (door.programming_status === "Removed" ? "Removed" : "Not verified");
        verified.className = door.verified ? "guest-access-ok" : "guest-access-muted";
    }
    if (!plan.doors.length) {
        const cell = rows.insertRow().insertCell();
        cell.colSpan = 4;
        cell.textContent = "No assigned locks.";
    }
    guestAccessElement("detail-panel").hidden = false;
}

async function loadGuestAccessPlan(poll = false) {
    clearTimeout(guestAccessPollTimer);
    const request = ++guestAccessRequest;
    if (!guestAccessPageActive()) return;
    if (!poll) {
        guestAccessPendingReveal = null;
        renderGuestEmailPreview(null);
        guestAccessElement("email-test-message").textContent = "";
        hideGuestAccessPin();
    }
    guestAccessCurrentPlan = null;
    setGuestAccessButtons(null);
    const select = guestAccessElement("reservation");
    const reservation = guestAccessReservations.find(
        item => String(item.id) === select.value
    );
    if (!poll) guestAccessElement("detail-panel").hidden = true;
    const message = guestAccessElement("message");
    if (!reservation) {
        guestAccessElement("detail-panel").hidden = true;
        message.textContent = "Select a reservation to view its access plan.";
        return;
    }
    if (!poll) message.textContent = "Loading access plan...";
    try {
        const result = await fetch(
            "guest-access-plan?reservation_id=" + encodeURIComponent(String(reservation.id)),
            {cache: "no-store"}
        );
        if (!result.ok) {
            if (result.status === 403) throw new Error("Administrator login required.");
            if (result.status === 409) throw new Error("Reservation or access schedule needs review.");
            throw new Error("Unable to load guest access plan.");
        }
        const plan = await result.json();
        if (request !== guestAccessRequest || !guestAccessPageActive()) return;
        renderGuestAccessPlan(reservation, plan);
        message.textContent = "Showing " + reservation.reservation_number +
            (plan.busy ? " — operation in progress." : " — saved access status.");
        if (plan.busy) {
            hideGuestAccessPin();
            guestAccessPollTimer = setTimeout(() => loadGuestAccessPlan(true), 2000);
        } else {
            await claimGuestAccessPin(plan, request);
            if (request === guestAccessRequest && guestAccessPageActive() &&
                plan.checkout_cleanup && plan.checkout_cleanup.automation_enabled &&
                (plan.status === "Scheduled" || plan.checkout_cleanup.state === "Retry")) {
                guestAccessPollTimer = setTimeout(() => loadGuestAccessPlan(true), 15000);
            }
        }
    } catch (error) {
        if (request !== guestAccessRequest || !guestAccessPageActive()) return;
        setGuestAccessButtons(null);
        renderGuestEmailPreview(null);
        hideGuestAccessPin();
        message.textContent = error.message || "Unable to load guest access plan.";
    }
}

async function loadGuestAccessReservations() {
    if (!guestAccessPageActive()) return;
    clearTimeout(guestAccessPollTimer);
    guestAccessPendingReveal = null;
    hideGuestAccessPin();
    guestAccessCurrentPlan = null;
    setGuestAccessButtons(null);
    const request = ++guestAccessListRequest;
    ++guestAccessRequest;
    const select = guestAccessElement("reservation");
    const previous = select.value;
    const refresh = guestAccessElement("refresh");
    select.disabled = true;
    refresh.disabled = true;
    guestAccessElement("detail-panel").hidden = true;
    guestAccessElement("message").textContent = "Loading reservations...";
    try {
        const result = await fetch("reservations", {cache: "no-store"});
        if (!result.ok) throw new Error("Unable to load reservations.");
        const data = await result.json();
        if (request !== guestAccessListRequest) return;
        const now = guestAccessLocalNow();
        guestAccessReservations = (data.reservations || []).slice().sort((a, b) => {
            const groupA = guestAccessReservationGroup(a, now);
            const groupB = guestAccessReservationGroup(b, now);
            if (groupA !== groupB) return groupA - groupB;
            return groupA >= 2 ? b.checkin.localeCompare(a.checkin)
                : a.checkin.localeCompare(b.checkin);
        });
        select.replaceChildren();
        const placeholder = document.createElement("option");
        placeholder.value = "";
        placeholder.textContent = guestAccessReservations.length
            ? "Select a reservation" : "No saved reservations";
        select.appendChild(placeholder);
        for (const reservation of guestAccessReservations) {
            const option = document.createElement("option");
            option.value = String(reservation.id);
            option.textContent = reservation.reservation_number + " — " +
                reservation.guest_name + " — " +
                guestAccessOptionDate(reservation.checkin) +
                " (" + reservation.status + ")";
            select.appendChild(option);
        }
        if (!guestAccessReservations.length) {
            guestAccessElement("message").textContent =
                "No saved reservations. Create one on the New Reservation page.";
            return;
        }
        select.disabled = false;
        const defaultReservation = guestAccessReservations.find(
            reservation => guestAccessReservationGroup(reservation, now) < 2
        );
        select.value = guestAccessReservations.some(
            reservation => String(reservation.id) === previous
        ) ? previous : (defaultReservation ? String(defaultReservation.id) : "");
        await loadGuestAccessPlan();
    } catch (error) {
        if (request !== guestAccessListRequest) return;
        select.replaceChildren(new Option("Unable to load reservations", ""));
        guestAccessElement("message").textContent = "Unable to load reservations.";
    } finally {
        if (request === guestAccessListRequest) refresh.disabled = false;
    }
}

guestAccessElement("reservation").addEventListener("change", () => loadGuestAccessPlan());
guestAccessElement("refresh").addEventListener("click", loadGuestAccessReservations);
for (const action of guestAccessActions) {
    guestAccessElement(action).addEventListener("click", () => startGuestAccessAction(action));
}
guestAccessElement("hide-pin").addEventListener("click", hideGuestAccessPin);
guestAccessElement("email-test-open").addEventListener("click", openGuestEmailTestDraft);
document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
        guestAccessPendingReveal = null;
        hideGuestAccessPin();
    }
});
window.addEventListener("pagehide", stopGuestAccessView);
</script>
            <section id="page-management-codes" class="page-section">
                <h2>Management Codes</h2>

                <p>Create and manage access for housekeeping,
                    maintenance and other authorized personnel.</p>

                <div id="management-admin-content" hidden>

                    <h3 id="management-heading">New Management Code</h3>

                    <form id="management-form">

                        <input type="hidden"
                            id="management-code-id"
                            name="code_id">

                        <input type="hidden"
                            name="csrf_token"
                            value="{{CSRF_TOKEN}}">
                        <div class="reservation-grid">

                            <div class="form-field">
                                <label>Code Name / Description</label>
                                <input type="text"
                                    name="code_name"
                                    placeholder="Housekeeping"
                                    maxlength="100"
                                    required>
                            </div>

                            <div class="form-field">
                                <label>Access PIN</label>

                                <div class="management-pin-row">
                                    <input type="password"
                                        id="management-pin"
                                        name="pin"
                                        inputmode="numeric"
                                        pattern="[0-9]{4}"
                                        maxlength="4"
                                        autocomplete="new-password"
                                        placeholder="4-digit PIN"
                                        required>

                                    <button type="button"
                                        id="management-generate-pin">
                                        Generate PIN
                                    </button>

                                    <button type="button"
                                        id="management-show-pin">
                                        Show
                                    </button>
                                </div>
                            </div>

                        </div>

                        <h3>Door Assignment</h3>

                        <p>Select the doors this code will access.</p>

                        <div class="management-building-options">

                            <label>
                                <input type="checkbox"
                                    id="management-all-doors">
                                Entire Property
                            </label>

                            <label>
                                <input type="checkbox"
                                    id="management-building-a">
                                Building A
                            </label>

                            <label>
                                <input type="checkbox"
                                    id="management-building-b">
                                Building B
                            </label>

                        </div>

                        <div id="management-door-list">
                            Loading configured doors...
                        </div>

                        <p>
                            Doors selected:
                            <strong id="management-door-count">0</strong>
                            of 48
                        </p>

                        <button type="button"
                            id="management-clear-doors"
                            class="secondary-button">
                            Clear Door Selection
                        </button>

                        <h3>Access Schedule</h3>

                        <label>Allowed Days</label>

                        <div class="management-days">

                            <label><input type="checkbox"
                                name="allowed_days" value="1" checked> Mon</label>

                            <label><input type="checkbox"
                                name="allowed_days" value="2" checked> Tue</label>

                            <label><input type="checkbox"
                                name="allowed_days" value="3" checked> Wed</label>

                            <label><input type="checkbox"
                                name="allowed_days" value="4" checked> Thu</label>

                            <label><input type="checkbox"
                                name="allowed_days" value="5" checked> Fri</label>

                            <label><input type="checkbox"
                                name="allowed_days" value="6" checked> Sat</label>

                            <label><input type="checkbox"
                                name="allowed_days" value="7" checked> Sun</label>

                        </div>

                        <p>
                            <label>
                                <input type="checkbox"
                                    id="management-all-day"
                                    name="all_day" checked>
                                24-hour access
                            </label>
                        </p>

                        <div class="reservation-grid">

                            <div class="form-field">
                                <label>Daily Start Time</label>
                                <input type="time"
                                    id="management-start-time"
                                    name="start_time"
                                    value="08:00" disabled>
                            </div>

                            <div class="form-field">
                                <label>Daily End Time</label>
                                <input type="time"
                                    id="management-end-time"
                                    name="end_time"
                                    value="17:00" disabled>
                            </div>

                            <div class="form-field">
                                <label>Effective Date</label>
                                <input type="date"
                                    id="management-effective-date"
                                    name="effective_date" required>
                            </div>

                            <div class="form-field">
                                <label>Expiration Date</label>
                                <input type="date"
                                    id="management-expiration-date"
                                    name="expiration_date" disabled>
                            </div>

                        </div>

                        <p>
                            <label>
                                <input type="checkbox"
                                    id="management-no-expiration" checked>
                                No expiration date
                            </label>
                        </p>

                        <p>
                            <label>
                                <input type="checkbox"
                                    name="enabled" disabled>
                                Enabled
                            </label>
                        </p>

                        <button type="submit"
                            id="management-submit">
                            Save Management Code
                        </button>
                        
                        <button type="button"
                            id="management-reset"
                            class="secondary-button">
                            Clear Form
                        </button>

                        <p id="management-message"
                            role="status"
                            aria-live="polite"></p>

                        <p class="management-notice">
                            Saving a code does not program a lock.
                            Automatic guest and recurring management access
                            are not enabled yet.
                        </p>
                        
                    </form>

                    <section id="management-schedule-card"
                        aria-labelledby="management-schedule-heading">
                        <h3 id="management-schedule-heading">Recurring Management Access</h3>
                        <div class="guest-access-notice">
                            <strong>Preview mode.</strong> Review upcoming timed access
                            windows and assigned locks. No recurring access is programmed yet.
                        </div>

                        <div class="management-schedule-selector">
                            <div class="form-field">
                                <label for="management-schedule-select">Saved management code</label>
                                <select id="management-schedule-select" disabled>
                                    <option value="">Select a management code</option>
                                </select>
                            </div>
                            <button id="management-schedule-refresh" type="button"
                                class="secondary-button">Refresh Schedule</button>
                        </div>
                        <p id="management-schedule-message" role="status" aria-live="polite">
                            Select a saved management code to preview its schedule.
                        </p>

                        <p id="management-schedule-last-action" role="status" aria-live="polite"></p>
                        <div id="management-schedule-details" hidden>
                            <dl class="guest-access-details">
                                <div>
                                    <dt>Allowed Days</dt>
                                    <dd id="management-schedule-days"></dd>
                                </div>
                                <div>
                                    <dt>Access Hours (Central Time)</dt>
                                    <dd id="management-schedule-hours"></dd>
                                </div>
                                <div>
                                    <dt>Effective Date</dt>
                                    <dd id="management-schedule-effective"></dd>
                                </div>
                                <div>
                                    <dt>Expiration Date (inclusive)</dt>
                                    <dd id="management-schedule-expiration"></dd>
                                </div>
                            </dl>
                            <div class="guest-access-summary">
                                <div class="guest-access-metric">
                                    <span>Assigned Locks</span>
                                    <strong id="management-schedule-doors">0</strong>
                                </div>
                                <div class="guest-access-metric">
                                    <span>Enabled Locks</span>
                                    <strong id="management-schedule-enabled">0</strong>
                                </div>
                                <div class="guest-access-metric">
                                    <span>Verified Programming</span>
                                    <strong id="management-schedule-verified">0</strong>
                                </div>
                            </div>

                            <p id="management-schedule-readiness" role="status"></p>
                            <p id="management-schedule-runtime"></p>
                            <p id="management-schedule-scheduler" role="status"></p>
                            <p id="management-schedule-last-scan" class="management-notice"></p>
                            <p id="management-schedule-programmed-window" hidden></p>
                            <p id="management-schedule-warning" class="management-error" hidden></p>
                            <div class="management-actions">
                                <button type="button" id="management-schedule-activate" disabled>
                                    Activate Recurring Access
                                </button>
                                <button type="button" id="management-schedule-pause"
                                    class="secondary-button" disabled>Pause &amp; Remove PIN</button>
                                <button type="button" id="management-schedule-revoke"
                                    class="management-revoke" disabled>Revoke Access</button>
                            </div>
                            <p id="management-schedule-action-help" class="management-notice"></p>
                            <p id="management-schedule-job" role="status" aria-live="polite"></p>
                            <p class="management-notice">
                                Each authorized interval will use a native temporary lock code.
                                Consecutive full days are combined into windows of up to seven
                                days. A later window must be programmed after the previous
                                one is cleared; a permanent code is never used as a fallback.
                            </p>

                            <div class="management-schedule-tables">
                                <div>
                                    <h3>Upcoming Access Windows</h3>
                                    <div class="management-schedule-scroll">
                                        <table>
                                            <thead><tr>
                                                <th scope="col">Starts</th>
                                                <th scope="col">Ends</th>
                                                <th scope="col">Policy</th>
                                            </tr></thead>
                                            <tbody id="management-schedule-windows"></tbody>
                                        </table>
                                    </div>
                                </div>
                                <div>
                                    <h3>Assigned Locks</h3>
                                    <div class="management-schedule-scroll">
                                        <table>
                                            <thead><tr>
                                                <th scope="col">Door</th>
                                                <th scope="col">Configuration</th>
                                                <th scope="col">Programming</th>
                                            </tr></thead>
                                            <tbody id="management-schedule-door-list"></tbody>
                                        </table>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </section>

                    <section id="management-pilot-card"
                        aria-labelledby="management-pilot-heading">
                        <h3 id="management-pilot-heading">A101 Main — Timed PIN Test</h3>
                        <p>Create a code named <strong>TEST A101</strong> with
                            only A101 Main selected. This pilot programs a
                            temporary PIN for up to 15 minutes.</p>

                        <div class="management-pilot-grid">
                            <div class="form-field">
                                <label for="management-pilot-select">Saved test code</label>
                                <select id="management-pilot-select" disabled>
                                    <option value="">Loading tests...</option>
                                </select>
                            </div>
                            <div class="management-pilot-details">
                                <p>Lock: <strong>A101 Main</strong></p>
                                <p>Status: <strong id="management-pilot-status"
                                    aria-live="polite">Not selected</strong></p>
                                <div id="management-pilot-window" hidden>
                                    <p>Starts: <strong id="management-pilot-start"></strong></p>
                                    <p>Expires: <strong id="management-pilot-end"></strong></p>
                                </div>
                                <p id="management-pilot-pin" hidden></p>
                            </div>
                        </div>

                        <div class="management-pilot-actions">
                            <button type="button" id="management-pilot-program"
                                disabled>Program Test PIN</button>
                            <button type="button" id="management-pilot-remove"
                                class="management-revoke" disabled>Remove Test PIN</button>
                            <button type="button" id="management-pilot-reconcile"
                                class="secondary-button" disabled>Verify and Recover</button>
                            <button type="button" id="management-pilot-show"
                                class="secondary-button" disabled>Show Test PIN</button>
                            <button type="button" id="management-pilot-refresh"
                                class="secondary-button">Refresh Status</button>
                        </div>
                        <p class="management-notice">
                            Test the actual keypad during and after the
                            scheduled window. A successful API result alone
                            is not physical keypad confirmation.
                        </p>
                        <p id="management-pilot-message" role="status"
                            aria-live="polite"></p>
                    </section>

                    <h3>Saved Management Codes</h3>

                    <div id="saved-management-codes">
                        Loading management codes...
                    </div>

                </div>

                <p id="management-access-message">
                    Checking administrator access...
                </p>

            </section>
            <section id="page-administration" class="page-section">
                <h2>Administration</h2>

                <h3>Property Settings</h3>

                <p>Buildings: 2</p>
                <p>Suites: 8</p>
                <p>Guest rooms: 32</p>
                <p>Configured locks: 48</p>

                <h3>Reservation Defaults</h3>

                <p>Check-in time: 2:30 PM</p>
                <p>Checkout time: 11:30 AM</p>
                <p>Time zone: America/Chicago</p>

                <h3>Staff Management</h3>

                <p>Administrator access</p>
                <p>Front desk access</p>

                <h3>System Information</h3>

                <p>Platform: Home Assistant</p>
                <p>Database: Local SQLite</p>
                <p>Lock integration: Schlage Wi-Fi</p>
            </section>

            <script>

                function resetReservationForm() {
                    const form = document.getElementById("reservation-form");

                    form.reset();
                    setDefaultReservationDates();
                    
                    document.getElementById("reservation-id").value = "";

                    form.action = "save-reservation";

                    document.getElementById("reservation-heading").textContent =
                        "New Guest Reservation";

                    document.getElementById("reservation-submit").textContent =
                        "Save Reservation";

                    document.getElementById("reservation-reset").textContent =
                        "Clear Form";

                    document.getElementById("reservation-message").textContent =
                        "Enter reservation details and click Save Reservation.";

                    document.querySelectorAll(".room-checkbox")
                        .forEach(checkbox => {
                            checkbox.checked = false;
                        });

                    updateRoomSelection();
                }

                document.getElementById("reservation-reset")
                    .addEventListener("click", resetReservationForm);

                function showPage(pageName) {
        if (pageName !== "guest-access") {
            stopGuestAccessView();
        }
        if (pageName === "reservations") {
            loadSavedReservations();
        }
        if (pageName !== "management-codes") {
            if (typeof stopManagementSchedulePreview === "function") {
                stopManagementSchedulePreview();
            }
            if (typeof hideManagementPilotPin === "function") {
                hideManagementPilotPin();
            }
            const managementPin = document.getElementById(
                "management-pin"
            );

            const managementShow = document.getElementById(
                "management-show-pin"
            );

            if (managementPin) {
                managementPin.type = "password";
            }

            if (managementShow) {
                managementShow.textContent = "Show";
            }
        }                
                    document.querySelectorAll(".page-section")
                        .forEach(section => {
                            section.classList.toggle(
                                "active",
                                section.id === "page-" + pageName
                            );
                        });

                    document.querySelectorAll("#main-navigation button")
                        .forEach(button => {
                            button.classList.toggle(
                                "active",
                                button.dataset.page === pageName
                            );
                        });
                    if (pageName === "guest-access") {
                        loadGuestAccessReservations();
                    }
                    if (pageName === "management-codes" &&
                        typeof loadManagementSchedule === "function") {
                        loadManagementSchedule();
                    }
                }

                document.querySelectorAll("#main-navigation button")
                    .forEach(button => {
                        button.addEventListener("click", () => {
                            showPage(button.dataset.page);
                        });
                    });

                showPage("dashboard");
            </script>
<script>
    fetch("doors")
        .then(response => {
            if (!response.ok) {
                throw new Error("Unable to load locks");
            }
            return response.json();
        })
        .then(data => {
            const doors = data.doors || [];
            const summary = document.getElementById("lock-summary");
            const container = document.getElementById("property-locks");

            summary.replaceChildren();
            container.replaceChildren();

            const enabledCount = doors.filter(
                door => Number(door.enabled) === 1
            ).length;

            const stats = [
                ["Configured Locks", doors.length],
                ["Enabled Locks", enabledCount],
                ["Disabled Locks", doors.length - enabledCount],
                ["Detected Locks", "Checking..."],
                ["Connected Locks", "Checking..."]
            ];
            stats.forEach(([label, value]) => {
                const card = document.createElement("div");
                card.className = "stat-card";

                const number = document.createElement("h2");
                number.textContent = value;
                if (label === "Detected Locks") {
                    number.id = "detected-lock-count";
                }

                if (label === "Connected Locks") {
                    number.id = "connected-lock-count";
                }
                const description = document.createElement("p");
                description.textContent = label;

                card.appendChild(number);
                card.appendChild(description);
                summary.appendChild(card);
            });

            const suites = new Map();

            doors.forEach(door => {
                if (!suites.has(door.suite_id)) {
                    suites.set(door.suite_id, []);
                }

                suites.get(door.suite_id).push(door);
            });

            suites.forEach((suiteDoors, suiteId) => {
                const card = document.createElement("div");
                card.className = "lock-suite-card";

                const heading = document.createElement("h3");
                heading.textContent = "Suite " + suiteId;
                card.appendChild(heading);

                suiteDoors.forEach(door => {
                    const row = document.createElement("div");
                    row.className = "lock-row";

                    const info = document.createElement("div");

                    const name = document.createElement("div");
                    name.className = "lock-name";

                    name.textContent = door.door_type === "common"
                        ? "Main Entrance"
                        : "Room " + door.door_name;

                    const entity = document.createElement("div");
                    entity.className = "lock-entity";
                    entity.textContent = door.entity_id;

                    info.appendChild(name);
                    info.appendChild(entity);

                    const liveStatus = document.createElement("div");
                    liveStatus.className = "lock-live-status";
                    liveStatus.id = "live-" + door.door_id;
                    liveStatus.textContent = "Checking...";
                    info.appendChild(liveStatus);
                    const status = document.createElement("span");

                    const enabled = Number(door.enabled) === 1;

                    status.className = enabled
                        ? "lock-enabled"
                        : "lock-disabled";

                    status.textContent = enabled
                        ? "Enabled"
                        : "Disabled";

                    const controls = document.createElement("div");
                    controls.className = "lock-controls";
                    controls.appendChild(status);

                    if (data.can_manage) {
                        const button = document.createElement("button");

                        button.type = "button";
                        button.id = "toggle-" + door.door_id;
                        button.className = "lock-toggle";
                        button.dataset.enabled = enabled ? "1" : "0";

                        button.textContent = enabled
                            ? "Disable"
                            : "Enable";

                        button.disabled = !enabled;

                        button.addEventListener("click", async () => {
                            const newEnabled =
                                button.dataset.enabled !== "1";

                            const action = newEnabled
                                ? "Enable"
                                : "Disable";

                            if (!confirm(
                                action + " " + door.entity_id + "?"
                            )) return;

                            button.disabled = true;

                            try {
                                const response = await fetch(
                                    "set-door-enabled",
                                    {
                                        method: "POST",
                                        headers: {
                                            "Content-Type":
                                                "application/x-www-form-urlencoded"
                                        },
                                        body: new URLSearchParams({
                                            door_id: door.door_id,
                                            enabled: newEnabled ? "1" : "0",
                                            csrf_token: "{{CSRF_TOKEN}}"
                                        })
                                    }
                                );

                                if (!response.ok) {
                                    throw new Error(
                                        "Unable to update lock. HTTP "
                                        + response.status
                                    );
                                }

                                const result = await response.json();

                                if (!result.success) {
                                    throw new Error("Lock update failed");
                                }

                                location.reload();

                            } catch (error) {
                                alert(error.message);
                                button.disabled = false;
                            }
                        });

                        controls.appendChild(button);
                    }

                    row.appendChild(info);
                    row.appendChild(controls);
                    card.appendChild(row);
                    });

                container.appendChild(card);
            });

            refreshLockStatus();
        })
        .catch(() => {
        document.getElementById("lock-summary").textContent =
                "Unable to load lock summary.";

            document.getElementById("property-locks").textContent =
                "Unable to load configured locks.";
        });
</script>
<script>
    async function refreshLockStatus() {
        try {
            const response = await fetch("lock-status", {
                cache: "no-store"
            });

            if (!response.ok) {
                throw new Error("Status request failed");
            }

            const data = await response.json();

            let detected = 0;
            let connected = 0;

            data.locks.forEach(lock => {
                if (lock.detected) {
                    detected++;
                }

                if (
                    lock.detected &&
                    !["unavailable", "unknown"].includes(lock.state)
                ) {
                    connected++;
                }

                const element = document.getElementById(
                    "live-" + lock.door_id
                );

                if (!element) return;

                const labels = {
                    locked: "Locked",
                    unlocked: "Unlocked",
                    unavailable: "Unavailable",
                    unknown: "Unknown",
                    not_detected: "Not Detected",
                    locking: "Locking",
                    unlocking: "Unlocking",
                    jammed: "Jammed",
                    open: "Open",
                    opening: "Opening"
                };

                let label = labels[lock.state] || lock.state;
                element.textContent = label;
                element.className = "lock-live-status live-" + lock.state;

                if (
                    lock.battery !== null &&
                    lock.battery !== undefined &&
                    Number.isFinite(Number(lock.battery)) &&
                    Number(lock.battery) >= 0 &&
                    Number(lock.battery) <= 100
                ) {
                    const battery = document.createElement("span");
                    const level = Number(lock.battery);

                    battery.textContent = " | Battery: " + level + "%";

                    battery.className = level <= 15
                        ? "battery-critical"
                        : level <= 30
                            ? "battery-low"
                            : "battery-good";

                    element.appendChild(battery);
                }

                const button = document.getElementById(
                    "toggle-" + lock.door_id
                );

                if (button) {
                    const enabled = button.dataset.enabled === "1";

                    button.disabled = !enabled && (
                        !lock.detected ||
                        !["locked", "unlocked"].includes(lock.state)
                    );
                }
            });

            document.getElementById("detected-lock-count")
                .textContent = detected;

            document.getElementById("connected-lock-count")
                .textContent = connected;

        } catch (error) {
            document.querySelectorAll(".lock-toggle")
                .forEach(button => {
                    button.disabled =
                        button.dataset.enabled !== "1";
                });
            document.querySelectorAll(".lock-live-status")
                .forEach(element => {
                    element.textContent = "Status unavailable";
                    element.className = "lock-live-status live-unknown";
                });

            ["detected-lock-count", "connected-lock-count"]
                .forEach(id => {
                    const element = document.getElementById(id);
                    if (element) element.textContent = "—";
                });
        } finally {
            setTimeout(refreshLockStatus, 30000);
        }
    }
</script>
<script>
    function updateManagementSelection() {
        const boxes = [
            ...document.querySelectorAll(".management-door-checkbox")
        ];

        const selected = boxes.filter(box => box.checked).length;

        document.getElementById("management-door-count")
            .textContent = selected;

        function updateGroup(control, members) {
            const count = members.filter(box => box.checked).length;

            control.checked =
                members.length > 0 && count === members.length;

            control.indeterminate =
                count > 0 && count < members.length;
        }

        updateGroup(
            document.getElementById("management-all-doors"),
            boxes
        );

        ["A", "B"].forEach(building => {
            updateGroup(
                document.getElementById(
                    "management-building-" + building.toLowerCase()
                ),
                boxes.filter(box => box.dataset.building === building)
            );
        });

        document.querySelectorAll(".management-suite")
            .forEach(suite => {
                updateGroup(
                    suite.querySelector(".management-suite-checkbox"),
                    [...suite.querySelectorAll(".management-door-checkbox")]
                );
            });
    }

    function renderManagementDoors(doors) {
        const container = document.getElementById(
            "management-door-list"
        );

        const previousSelection = new Set(
            [...container.querySelectorAll(".management-door-checkbox:checked")]
                .map(box => box.value)
        );
        container.replaceChildren();

        const suites = new Map();

        doors.forEach(door => {
            if (!suites.has(door.suite_id)) {
                suites.set(door.suite_id, []);
            }

            suites.get(door.suite_id).push(door);
        });

        suites.forEach((suiteDoors, suiteId) => {
            const group = document.createElement("fieldset");
            group.className = "management-suite";

            const legend = document.createElement("legend");
            legend.textContent = "Suite " + suiteId;
            group.appendChild(legend);

            const suiteLabel = document.createElement("label");
            suiteLabel.className = "management-suite-select";

            const suiteCheckbox = document.createElement("input");
            suiteCheckbox.type = "checkbox";
            suiteCheckbox.className = "management-suite-checkbox";

            suiteCheckbox.addEventListener("change", () => {
                group.querySelectorAll(".management-door-checkbox")
                    .forEach(box => {
                        box.checked = suiteCheckbox.checked;
                    });

                updateManagementSelection();
            });

            suiteLabel.appendChild(suiteCheckbox);
            suiteLabel.appendChild(
                document.createTextNode(" Entire Suite")
            );

            group.appendChild(suiteLabel);

            const grid = document.createElement("div");
            grid.className = "management-door-grid";

            suiteDoors.forEach(door => {
                const label = document.createElement("label");
                label.className = "management-door-option";

                const box = document.createElement("input");
                box.type = "checkbox";
                box.name = "doors";
                box.value = door.door_id;
                box.dataset.building = door.building;
                box.className = "management-door-checkbox";
                box.checked = previousSelection.has(door.door_id);

                box.addEventListener(
                    "change",
                    updateManagementSelection
                );

                label.appendChild(box);

                label.appendChild(document.createTextNode(
                    door.door_type === "common"
                        ? "Main Entrance"
                        : "Room " + door.door_name
                ));

                grid.appendChild(label);
            });

            group.appendChild(grid);
            container.appendChild(group);
        });

        updateManagementSelection();
    }

    document.getElementById("management-all-doors")
        .addEventListener("change", function() {
            document.querySelectorAll(".management-door-checkbox")
                .forEach(box => {
                    box.checked = this.checked;
                });

            updateManagementSelection();
        });

    ["A", "B"].forEach(building => {
        document.getElementById(
            "management-building-" + building.toLowerCase()
        ).addEventListener("change", function() {
            document.querySelectorAll(".management-door-checkbox")
                .forEach(box => {
                    if (box.dataset.building === building) {
                        box.checked = this.checked;
                    }
                });

            updateManagementSelection();
        });
    });

    document.getElementById("management-clear-doors")
        .addEventListener("click", () => {
            document.querySelectorAll(".management-door-checkbox")
                .forEach(box => {
                    box.checked = false;
                });

            updateManagementSelection();
        });

    function updateManagementSchedule() {
        const allDay = document.getElementById(
            "management-all-day"
        ).checked;

        document.getElementById("management-start-time")
            .disabled = allDay;

        document.getElementById("management-end-time")
            .disabled = allDay;

        document.getElementById("management-expiration-date")
            .disabled = document.getElementById(
                "management-no-expiration"
            ).checked;
    }

    document.getElementById("management-all-day")
        .addEventListener("change", updateManagementSchedule);

    document.getElementById("management-no-expiration")
        .addEventListener("change", updateManagementSchedule);

    function setManagementDefaultDate() {
        const today = new Intl.DateTimeFormat("en-CA", {
            timeZone: "America/Chicago",
            year: "numeric",
            month: "2-digit",
            day: "2-digit"
        }).formatToParts(new Date());

        const parts = Object.fromEntries(
            today.map(part => [part.type, part.value])
        );

        document.getElementById("management-effective-date")
            .value = parts.year + "-" + parts.month + "-" + parts.day;
    }

    document.getElementById("management-generate-pin")
        .addEventListener("click", () => {
            if (!window.crypto || !window.crypto.getRandomValues) {
                alert("Secure PIN generation is unavailable.");
                return;
            }

            const random = new Uint32Array(1);

            do {
                window.crypto.getRandomValues(random);
            } while (random[0] >= 4294960000);

            document.getElementById("management-pin").value =
                String(random[0] % 10000).padStart(4, "0");
        });

    document.getElementById("management-show-pin")
        .addEventListener("click", async function() {
            if (managementBusy) {
                return;
            }

            const pin = document.getElementById("management-pin");
            const codeId = document.getElementById(
                "management-code-id"
            ).value;

            if (pin.type === "text") {
                pin.type = "password";
                this.textContent = "Show";
                return;
            }

            if (codeId && !pin.value) {
                const form = document.getElementById(
                    "management-form"
                );

                const parameters = new URLSearchParams();

                parameters.set("code_id", codeId);
                parameters.set(
                    "csrf_token",
                    form.elements["csrf_token"].value
                );

                this.disabled = true;
                managementBusy = true;

                try {
                    const result = await managementRequest(
                        "reveal-management-pin",
                        parameters
                    );

                    if (
                        document.getElementById(
                            "management-code-id"
                        ).value !== codeId
                        || pin.value
                        || !document.getElementById(
                            "page-management-codes"
                        ).classList.contains("active")
                    ) {
                        return;
                    }

                    if (!/^[0-9]{4}$/.test(result.pin)) {
                        throw new Error(
                            "Invalid saved PIN"
                        );
                    }

                    pin.value = result.pin;
                    pin.type = "text";
                    this.textContent = "Hide";

                } catch (error) {
                    showManagementMessage(
                        error.message,
                        false
                    );

                } finally {
                    this.disabled = false;
                    managementBusy = false;
                }

                return;
            }

            pin.type = "text";
            this.textContent = "Hide";
        });
        
    let managementBusy = false;

    function showManagementMessage(message, success) {
        const element = document.getElementById(
            "management-message"
        );

        element.textContent = message;

        element.className = success
            ? "management-success"
            : "management-error";
    }

    function resetManagementForm() {
        const form = document.getElementById("management-form");

        form.reset();

        document.getElementById("management-code-id").value = "";

        document.getElementById("management-heading")
            .textContent = "New Management Code";

        document.getElementById("management-submit")
            .textContent = "Save Management Code";

        document.getElementById("management-reset")
            .textContent = "Clear Form";

        const pin = document.getElementById("management-pin");

        pin.value = "";
        pin.required = true;
        pin.type = "password";
        pin.placeholder = "4-digit PIN";

        document.getElementById("management-show-pin")
            .textContent = "Show";

        setManagementDefaultDate();
        updateManagementSchedule();
        updateManagementSelection();

        showManagementMessage("", true);
    }

    document.getElementById("management-reset")
        .addEventListener("click", () => {
            if (!managementBusy) {
                resetManagementForm();
            }
        });

    function editManagementCode(code) {
        if (managementBusy) {
            return;
        }

        resetManagementForm();

        const form = document.getElementById("management-form");

        document.getElementById("management-code-id").value =
            code.id;

        form.elements.namedItem("code_name").value =
            code.code_name;

        const pin = document.getElementById("management-pin");

        pin.value = "";
        pin.required = false;
        pin.placeholder = "PIN saved - click Show";

        const selectedDoors = new Set(
            code.doors.map(door => door.door_id)
        );

        document.querySelectorAll(".management-door-checkbox")
            .forEach(box => {
                box.checked = selectedDoors.has(box.value);
            });

        const days = code.allowed_days.split(",");

        form.querySelectorAll('input[name="allowed_days"]')
            .forEach(box => {
                box.checked = days.includes(box.value);
            });

        document.getElementById("management-all-day").checked =
            Boolean(code.all_day);

        document.getElementById("management-start-time").value =
            code.start_time || "08:00";

        document.getElementById("management-end-time").value =
            code.end_time || "17:00";

        document.getElementById("management-effective-date").value =
            code.effective_date;

        document.getElementById("management-expiration-date").value =
            code.expiration_date || "";

        document.getElementById("management-no-expiration").checked =
            !code.expiration_date;

        document.getElementById("management-heading")
            .textContent = "Edit Management Code";

        document.getElementById("management-submit")
            .textContent = "Update Management Code";

        document.getElementById("management-reset")
            .textContent = "Cancel Editing";

        updateManagementSchedule();
        updateManagementSelection();

        document.getElementById("management-heading")
            .scrollIntoView({
                behavior: "smooth",
                block: "start"
            });
    }

    async function managementRequest(endpoint, parameters) {
        const response = await fetch(endpoint, {
            method: "POST",
            headers: {
                "Content-Type":
                    "application/x-www-form-urlencoded"
            },
            body: parameters
        });

        let result;

        try {
            result = await response.json();
        } catch (error) {
            throw new Error(
                "Request failed. HTTP " + response.status
            );
        }

        if (!response.ok || !result.success) {
            throw new Error(
                result.error || result.message || "Management code request failed"
            );
        }

        return result;
    }

    document.getElementById("management-form")
        .addEventListener("submit", async event => {
            event.preventDefault();

            if (managementBusy) {
                return;
            }

            const form = event.currentTarget;
            const parameters = new URLSearchParams(
                new FormData(form)
            );

            const codeId = document.getElementById(
                "management-code-id"
            ).value;

            const allDay = document.getElementById(
                "management-all-day"
            ).checked;

            const noExpiration = document.getElementById(
                "management-no-expiration"
            ).checked;

            parameters.set("all_day", allDay ? "1" : "0");

            if (allDay) {
                parameters.set("start_time", "");
                parameters.set("end_time", "");
            }

            if (noExpiration) {
                parameters.set("expiration_date", "");
            } else if (!parameters.get("expiration_date")) {
                showManagementMessage(
                    "Enter an expiration date.",
                    false
                );
                return;
            }

            if (!parameters.getAll("doors").length) {
                showManagementMessage(
                    "Select at least one door.",
                    false
                );
                return;
            }

            if (!parameters.getAll("allowed_days").length) {
                showManagementMessage(
                    "Select at least one weekday.",
                    false
                );
                return;
            }

            const endpoint = codeId
                ? "update-management-code"
                : "save-management-code";

            const button = document.getElementById(
                "management-submit"
            );

            managementBusy = true;
            button.disabled = true;

            try {
                const result = await managementRequest(
                    endpoint,
                    parameters
                );

                resetManagementForm();

                await loadManagementCodes();

                showManagementMessage(result.message, true);

            } catch (error) {
                showManagementMessage(error.message, false);

            } finally {
                managementBusy = false;
                button.disabled = false;
            }
        });

    async function revokeManagementCode(code) {
        if (managementBusy) {
            return;
        }

        if (!confirm(
            "Revoke management code: " + code.code_name + "?"
        )) {
            return;
        }

        managementBusy = true;

        const button = document.getElementById(
            "management-submit"
        );

        button.disabled = true;

        try {
            const parameters = new URLSearchParams({
                code_id: String(code.id),
                csrf_token: "{{CSRF_TOKEN}}"
            });

            const result = await managementRequest(
                "revoke-management-code",
                parameters
            );

            resetManagementForm();

            await loadManagementCodes();

            showManagementMessage(result.message, true);

        } catch (error) {
            showManagementMessage(error.message, false);

        } finally {
            managementBusy = false;
            button.disabled = false;
        }
    }

    let managementScheduleRequest = 0;
    let managementSchedulePlan = null;
    let managementScheduleLoading = false;
    let managementScheduleSubmitting = false;
    let managementScheduleWatch = null;

    function managementScheduleElement(suffix) {
        return document.getElementById("management-schedule-" + suffix);
    }

    function managementSchedulePageActive() {
        return document.getElementById("page-management-codes").classList.contains("active");
    }

    function stopManagementSchedulePreview() {
        ++managementScheduleRequest;
        managementSchedulePlan = null;
        managementScheduleLoading = false;
        managementScheduleElement("details").hidden = true;
        managementScheduleElement("refresh").disabled = false;
    }

    function managementPolicyDate(value) {
        if (!value) return "No expiration";
        const date = new Date(value + "T00:00:00Z");
        if (Number.isNaN(date.getTime())) return value;
        return new Intl.DateTimeFormat("en-US", {
            timeZone: "UTC", month: "short", day: "numeric", year: "numeric"
        }).format(date);
    }

    function managementPolicyTime(value) {
        if (!value) return "";
        const [hour, minute] = value.split(":").map(Number);
        if (!Number.isInteger(hour) || !Number.isInteger(minute)) return value;
        return (hour % 12 || 12) + ":" + String(minute).padStart(2, "0") +
            (hour < 12 ? " AM" : " PM");
    }

    function renderManagementScheduleOptions(codes) {
        const select = managementScheduleElement("select");
        const previous = select.value;
        stopManagementSchedulePreview();
        select.replaceChildren();
        const usable = codes.filter(code =>
            (code.status !== "Revoked" ||
                String(code.id) === managementScheduleWatch?.code_id) &&
            !code.code_name.trim().toUpperCase().startsWith("TEST ")
        );
        const placeholder = document.createElement("option");
        placeholder.value = "";
        placeholder.textContent = usable.length
            ? "Select a management code" : "No recurring management codes saved";
        select.appendChild(placeholder);

        for (const code of usable) {
            const option = document.createElement("option");
            option.value = String(code.id);
            option.textContent = code.code_name;
            select.appendChild(option);
        }
        select.disabled = !usable.length || Boolean(managementScheduleWatch);
        if (usable.length) {
            const desired = managementScheduleWatch?.code_id || previous;
            select.value = usable.some(code => String(code.id) === desired)
                ? desired : String(usable[0].id);
        }
        if (managementSchedulePageActive()) loadManagementSchedule();
    }

    function renderManagementSchedule(plan) {
        const dayNames = {
            "1": "Mon", "2": "Tue", "3": "Wed", "4": "Thu",
            "5": "Fri", "6": "Sat", "7": "Sun"
        };
        const days = plan.allowed_days.slice().sort();
        managementScheduleElement("days").textContent =
            days.length === 7 ? "Every day" : days.map(day => dayNames[day] || day).join(", ");
        managementScheduleElement("hours").textContent = plan.all_day ? "24 hours" :
            managementPolicyTime(plan.start_time) + " – " + managementPolicyTime(plan.end_time);
        managementScheduleElement("effective").textContent = managementPolicyDate(plan.effective_date);
        managementScheduleElement("expiration").textContent = managementPolicyDate(plan.expiration_date);
        managementScheduleElement("doors").textContent = plan.door_count;
        managementScheduleElement("enabled").textContent = plan.enabled_door_count;
        managementScheduleElement("verified").textContent =
            plan.doors.filter(door => door.verified).length + " / " + plan.door_count;
        const ready = managementScheduleElement("readiness");
        ready.textContent = plan.readiness;
        ready.className = plan.configuration_ready ? "management-success" : "management-pending";

        const runtime = plan.runtime;
        if (runtime.phase === "Scheduled") {
            ready.textContent = "Native access window verified on assigned locks";
            ready.className = "management-success";
        } else if (runtime.phase === "Review") {
            ready.textContent = "Manual verification required before access can resume";
            ready.className = "management-error";
        }
        const runtimeLine = managementScheduleElement("runtime");
        runtimeLine.textContent = "Recurring status: " + runtime.phase + " — " + runtime.message;
        runtimeLine.className = runtime.phase === "Review" ? "management-error" : "";
        const scheduler = plan.scheduler;
        const schedulerLine = managementScheduleElement("scheduler");
        const schedulerMode = scheduler.suspended ? "Suspended — review required" :
            !scheduler.running ? "Not running" :
            scheduler.live_renewal_enabled ? "Running — automatic renewal enabled" :
            "Running — preview mode (no lock changes)";
        schedulerLine.textContent = "Renewal Scheduler: " + schedulerMode;
        schedulerLine.className = scheduler.suspended || !scheduler.running ||
            scheduler.scan_ok === false ? "management-error" : "management-success";
        const lastScan = managementScheduleElement("last-scan");
        const due = scheduler.due_count === null ? "unknown" : String(scheduler.due_count);
        lastScan.textContent = (scheduler.last_scan_at
            ? "Last check: " + formatGuestAccessTime(scheduler.last_scan_at) +
                " · Windows due: " + due + " · " + scheduler.message
            : scheduler.message);
        if (scheduler.invalid_count > 0) {
            lastScan.textContent += " · Invalid tracked windows: " + scheduler.invalid_count;
        }

        const programmedWindow = managementScheduleElement("programmed-window");
        programmedWindow.hidden = !(runtime.window_start && runtime.window_end);
        programmedWindow.textContent = programmedWindow.hidden ? "" :
            "Tracked access window: " + formatGuestAccessTime(runtime.window_start) +
            " – " + formatGuestAccessTime(runtime.window_end);

        const warning = managementScheduleElement("warning");
        warning.hidden = !plan.review_dates.length;
        warning.textContent = plan.review_dates.length
            ? "Daylight-saving time boundary needs review; no window calculated for " +
                plan.review_dates.map(managementPolicyDate).join(", ") + "."
            : "";

        const windows = managementScheduleElement("windows");
        windows.replaceChildren();
        for (const window of plan.windows) {
            const row = windows.insertRow();
            row.insertCell().textContent = formatGuestAccessTime(window.start);
            row.insertCell().textContent = formatGuestAccessTime(window.end);
            row.insertCell().textContent = window.state;
        }
        if (!plan.windows.length) {
            const cell = windows.insertRow().insertCell();
            cell.colSpan = 3;
            cell.textContent = "No future authorized windows.";
        }

        const doors = managementScheduleElement("door-list");
        doors.replaceChildren();
        for (const door of plan.doors) {
            const row = doors.insertRow();
            row.insertCell().textContent = guestAccessDoorName(door.door_id);
            const config = row.insertCell();
            config.textContent = !door.configured ? "Not configured" :
                door.enabled ? "Enabled" : "Not enabled";
            config.className = door.configured && door.enabled
                ? "management-success" : "management-pending";
            const status = row.insertCell();
            status.textContent = door.programming_status === "Pending"
                ? "Not programmed" : door.programming_status;
            if (door.programming_status === "Uncertain") status.className = "management-error";
        }
        if (!plan.doors.length) {
            const cell = doors.insertRow().insertCell();
            cell.colSpan = 3;
            cell.textContent = "No assigned doors.";
        }
        const actionState = plan.actions;
        managementSchedulePlan = plan;
        for (const action of ["activate", "pause", "revoke"]) {
            managementScheduleElement(action).disabled =
                managementScheduleSubmitting || actionState.busy || !actionState["can_" + action];
        }
        managementScheduleElement("action-help").textContent = actionState.message;
        const job = actionState.job;
        const jobLine = managementScheduleElement("job");
        jobLine.textContent = job ? job.state + " — " + job.message :
            actionState.busy ? "Another recurring management operation is running." : "";
        jobLine.className = job && job.state === "Failed" ? "management-error" :
            job && job.state === "Succeeded" ? "management-success" : "management-pending";
        managementScheduleElement("details").hidden = false;

        if (managementScheduleWatch &&
            String(plan.code_id) === managementScheduleWatch.code_id) {
            const matches = job && job.job_id === managementScheduleWatch.job_id;
            const completed = managementScheduleElement("last-action");
            if (matches && job.state !== "Running") {
                completed.textContent = plan.name + ": " + job.message;
                completed.className = job.state === "Succeeded" ? "management-success" : "management-error";
                managementScheduleWatch = null;
                managementScheduleElement("select").disabled = false;
                setTimeout(loadManagementCodes, 0);
            } else if (!matches && !actionState.busy) {
                completed.textContent = "Previous operation result unavailable; review saved lock status.";
                completed.className = "management-error";
                managementScheduleWatch = null;
                managementScheduleElement("select").disabled = false;
            }
        }
    }

    async function loadManagementSchedule(refreshInPlace = false) {
        const request = ++managementScheduleRequest;
        const select = managementScheduleElement("select");
        const message = managementScheduleElement("message");
        if (refreshInPlace !== true) {
            managementScheduleElement("details").hidden = true;
            managementSchedulePlan = null;
        }
        if (!managementSchedulePageActive()) return;
        if (!select.value && !managementScheduleWatch) {
            message.textContent = "Select a saved management code to preview its schedule.";
            managementScheduleElement("refresh").disabled = false;
            return;
        }
        const code_id = managementScheduleWatch?.code_id || select.value;
        managementScheduleElement("refresh").disabled = true;
        managementScheduleLoading = true;
        if (refreshInPlace !== true) {
            message.textContent = "Calculating authorized access windows...";
        }
        try {
            const response = await fetch(
                "management-schedule?code_id=" + encodeURIComponent(code_id),
                {cache: "no-store"}
            );
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || "Unable to retrieve management schedule.");
            if (request !== managementScheduleRequest || !managementSchedulePageActive()) return;
            renderManagementSchedule(data);
            message.textContent = data.name + (
                data.runtime.phase === "Scheduled" ? " — verified native access window." :
                " — saved recurring access policy."
            );
        } catch (error) {
            if (request === managementScheduleRequest && managementSchedulePageActive()) {
                message.textContent = error.message || "Unable to load management schedule.";
                managementSchedulePlan = null;
                for (const action of ["activate", "pause", "revoke"]) {
                    managementScheduleElement(action).disabled = true;
                }
            }
        } finally {
            if (request === managementScheduleRequest) {
                managementScheduleLoading = false;
                managementScheduleElement("refresh").disabled = false;
            }
        }
    }

    async function requestManagementScheduleAction(action) {
        const plan = managementSchedulePlan;
        if (!plan || managementBusy || managementScheduleSubmitting ||
            !plan.actions["can_" + action] || plan.actions.busy) return;
        const descriptions = {
            activate: "Program the first authorized access window on every assigned lock?",
            pause: "Remove this code from every assigned lock and keep the saved PIN for later activation?",
            revoke: "Remove access on every assigned lock, then permanently revoke this saved PIN?"
        };
        if (!confirm(plan.name + ": " + descriptions[action])) return;

        managementScheduleSubmitting = true;
        managementBusy = true;
        const feedback = managementScheduleElement("last-action");
        feedback.textContent = "Submitting " + action + " request...";
        feedback.className = "management-pending";
        for (const item of ["activate", "pause", "revoke"]) {
            managementScheduleElement(item).disabled = true;
        }
        try {
            const result = await managementRequest(
                "management-schedule-action",
                new URLSearchParams({
                    code_id: String(plan.code_id), action,
                    revision: plan.actions.revision, confirm: "1",
                    csrf_token: "{{CSRF_TOKEN}}"
                })
            );
            managementScheduleWatch = {job_id: result.job_id, code_id: String(plan.code_id)};
            managementScheduleElement("select").disabled = true;
            feedback.textContent = "Operation accepted — waiting for verified lock results.";
        } catch (error) {
            feedback.textContent = error.message;
            feedback.className = "management-error";
        } finally {
            managementScheduleSubmitting = false;
            managementBusy = false;
            if (managementSchedulePageActive()) {
                managementScheduleElement("select").value = String(plan.code_id);
                await loadManagementSchedule(true);
            }
        }
    }

    managementScheduleElement("select").addEventListener("change", () => loadManagementSchedule());
    managementScheduleElement("refresh").addEventListener("click", () => loadManagementSchedule());
    for (const action of ["activate", "pause", "revoke"]) {
        managementScheduleElement(action).addEventListener("click",
            () => requestManagementScheduleAction(action));
    }
    setInterval(() => {
        if (managementSchedulePageActive() && !managementScheduleLoading &&
            !managementScheduleSubmitting && (managementScheduleWatch ||
            managementSchedulePlan?.actions.busy)) {
            loadManagementSchedule(true);
        }
    }, 3000);

    // The pilot shares the existing busy flag, preventing concurrent
    // management writes from the same browser.
    let managementPilotTests = new Map();
    let managementPilotPinTimer = null;

    function pilotElement(suffix) {
        return document.getElementById("management-pilot-" + suffix);
    }

    function selectedPilot() {
        return managementPilotTests.get(pilotElement("select").value);
    }

    function hideManagementPilotPin() {
        if (managementPilotPinTimer !== null) {
            clearTimeout(managementPilotPinTimer);
            managementPilotPinTimer = null;
        }
        const pin = pilotElement("pin");
        pin.textContent = "";
        pin.hidden = true;
        pilotElement("show").textContent = "Show Test PIN";
    }

    function showPilotMessage(message, success) {
        const element = pilotElement("message");
        element.textContent = message;
        element.className = success
            ? "management-success" : "management-error";
    }

    function formatPilotTime(value) {
        const date = new Date(value);
        if (!value || Number.isNaN(date.getTime())) return "Not recorded";
        return new Intl.DateTimeFormat("en-US", {
            timeZone: "America/Chicago",
            month: "short", day: "numeric",
            hour: "numeric", minute: "2-digit",
            timeZoneName: "short"
        }).format(date);
    }

    function pilotStatusLabel(test) {
        if (!test) return "No eligible test selected";
        const state = test.door.programming_status;
        if (state === "Programmed") {
            if (!test.window) return "Programmed — window not recorded";
            const start = Date.parse(test.window.start);
            const end = Date.parse(test.window.end);
            if (!Number.isFinite(start) || !Number.isFinite(end)) {
                return "Programmed — window needs review";
            }
            if (Date.now() >= end) return "Scheduled window ended — remove test PIN";
            if (Date.now() < start) return "Verified — waiting for start";
            return "Verified — scheduled access window";
        }
        const labels = {
            Pending: "Ready — not programmed",
            Removed: "Removal verified",
            Programming: "Programming…",
            Removing: "Removing…",
            Uncertain: "Verification required — do not use PIN"
        };
        if (state === "Pending" && !test.door.enabled) {
            return "Enable A101 Main in Lock Management";
        }
        return labels[state] || state;
    }

    function refreshPilotDetails() {
        const test = selectedPilot();
        const state = test ? test.door.programming_status : "";
        const status = pilotElement("status");
        status.textContent = pilotStatusLabel(test);
        status.className = state === "Uncertain" ? "management-error"
            : ["Programmed", "Removed"].includes(state)
                ? "management-success" : "management-pending";

        const window = test && test.window;
        pilotElement("window").hidden = !window;
        pilotElement("start").textContent = window ? formatPilotTime(window.start) : "";
        pilotElement("end").textContent = window ? formatPilotTime(window.end) : "";

        pilotElement("select").disabled = managementBusy || !managementPilotTests.size;
        pilotElement("program").disabled = managementBusy || !test || !test.can_program;
        pilotElement("remove").disabled = managementBusy || !test || !test.can_remove;
        pilotElement("reconcile").disabled =
            managementBusy || !test || !test.can_reconcile;
        pilotElement("show").disabled = managementBusy || !test
            || ["Uncertain", "Programming", "Removing"].includes(state);
        pilotElement("refresh").disabled = managementBusy;
    }

    function renderManagementPilot(tests) {
        hideManagementPilotPin();
        const select = pilotElement("select");
        const previous = select.value;
        managementPilotTests = new Map(
            tests.map(test => [String(test.code_id), test])
        );
        select.replaceChildren();
        if (!tests.length) {
            const option = document.createElement("option");
            option.value = "";
            option.textContent = "Create TEST A101 first";
            select.appendChild(option);
        } else {
            tests.forEach(test => {
                const option = document.createElement("option");
                option.value = String(test.code_id);
                option.textContent = test.name;
                select.appendChild(option);
            });
            if (managementPilotTests.has(previous)) select.value = previous;
        }
        refreshPilotDetails();
    }

    pilotElement("select").addEventListener("change", () => {
        hideManagementPilotPin();
        showPilotMessage("", true);
        refreshPilotDetails();
    });

    async function runManagementPilot(action) {
        const test = selectedPilot();
        if (managementBusy || !test ||
            (action === "program" && !test.can_program) ||
            (action === "remove" && !test.can_remove) ||
            (action === "reconcile" && !test.can_reconcile)) return;

        const prompts = {
            program: "Program a temporary test PIN on A101 Main for up to 15 minutes?",
            remove: "Remove the verified test PIN from A101 Main?",
            reconcile: "Check A101 Main and clear the uncertain state only if the test PIN is absent?"
        };
        if (!confirm(prompts[action])) return;

        hideManagementPilotPin();
        managementBusy = true;
        refreshPilotDetails();
        showPilotMessage("Checking A101 Main. Please wait…", true);
        const endpoints = {
            program: "program-management-test",
            remove: "remove-management-test",
            reconcile: "reconcile-management-test"
        };
        let resultMessage = "";
        let success = false;
        try {
            const parameters = new URLSearchParams({
                code_id: String(test.code_id),
                csrf_token: "{{CSRF_TOKEN}}",
                confirm: "1"
            });
            const result = await managementRequest(endpoints[action], parameters);
            success = true;
            resultMessage = result.message;
            if (result.start && result.end) {
                resultMessage += ". Starts " + formatPilotTime(result.start)
                    + "; expires " + formatPilotTime(result.end) + ".";
            }
        } catch (error) {
            resultMessage = error.message + " Check the status before retrying.";
        } finally {
            // Refresh authoritative database state even after a timeout.
            // Do not automatically repeat a physical programming request.
            await loadManagementCodes();
            managementBusy = false;
            refreshPilotDetails();
            showPilotMessage(resultMessage, success);
        }
    }

    pilotElement("program").addEventListener("click", () => runManagementPilot("program"));
    pilotElement("remove").addEventListener("click", () => runManagementPilot("remove"));
    pilotElement("reconcile").addEventListener("click", () => runManagementPilot("reconcile"));

    pilotElement("refresh").addEventListener("click", async () => {
        if (managementBusy) return;
        managementBusy = true;
        hideManagementPilotPin();
        refreshPilotDetails();
        try {
            const loaded = await loadManagementCodes();
            if (loaded) showPilotMessage("Test status refreshed.", true);
        } finally {
            managementBusy = false;
            refreshPilotDetails();
        }
    });

    pilotElement("show").addEventListener("click", async () => {
        const test = selectedPilot();
        if (managementBusy || !test) return;
        if (!pilotElement("pin").hidden) {
            hideManagementPilotPin();
            return;
        }
        managementBusy = true;
        refreshPilotDetails();
        try {
            const result = await managementRequest("reveal-management-pin",
                new URLSearchParams({
                    code_id: String(test.code_id),
                    csrf_token: "{{CSRF_TOKEN}}"
                })
            );
            if (selectedPilot() !== test ||
                !document.getElementById("page-management-codes")
                    .classList.contains("active")) return;
            if (!/^[0-9]{4}$/.test(result.pin)) throw new Error("Invalid saved PIN");
            pilotElement("pin").textContent = result.pin;
            pilotElement("pin").hidden = false;
            pilotElement("show").textContent = "Hide Test PIN";
            managementPilotPinTimer = setTimeout(hideManagementPilotPin, 30000);
        } catch (error) {
            showPilotMessage(error.message, false);
        } finally {
            managementBusy = false;
            refreshPilotDetails();
        }
    });

    setInterval(refreshPilotDetails, 15000);

    async function loadManagementCodes() {
        const content = document.getElementById(
            "management-admin-content"
        );

        const message = document.getElementById(
            "management-access-message"
        );

        try {
            const doorResponse = await fetch("doors", {
                cache: "no-store"
            });

            if (!doorResponse.ok) {
                throw new Error("Unable to retrieve doors");
            }

            const doorData = await doorResponse.json();

            if (!doorData.can_manage) {
                renderManagementPilot([]);
                renderManagementScheduleOptions([]);
                content.hidden = true;
                message.hidden = false;
                message.textContent = "Administrator access required.";
                return false;
            }

            const response = await fetch("management-codes", {
                cache: "no-store"
            });

            if (!response.ok) {
                throw new Error("Unable to retrieve management codes");
            }

            const data = await response.json();

            renderManagementDoors(doorData.doors);
            renderManagementPilot(data.pilot_tests || []);
            renderManagementScheduleOptions(data.codes || []);

            const container = document.getElementById(
                "saved-management-codes"
            );

            container.replaceChildren();

            if (!data.codes.length) {
                container.textContent = "No management codes saved.";
            } else {
                const table = document.createElement("table");
                const header = table.insertRow();

                [
                    "Code Name",
                    "Doors",
                    "Allowed Days",
                    "Access Hours",
                    "Effective Date",
                    "Expiration",
                    "Status",
                    "Actions"
                ].forEach(label => {
                    const th = document.createElement("th");
                    th.textContent = label;
                    header.appendChild(th);
                });

                const dayNames = {
                    "1": "Mon", "2": "Tue", "3": "Wed",
                    "4": "Thu", "5": "Fri", "6": "Sat",
                    "7": "Sun"
                };

                data.codes.forEach(code => {
                    const row = table.insertRow();
                    const test = managementPilotTests.get(String(code.id));
                    const days = code.allowed_days.split(",")
                        .map(day => dayNames[day] || day)
                        .join(", ");

                    [
                        code.code_name,
                        code.door_count,
                        days,
                        code.all_day
                            ? "24 Hours"
                            : code.start_time + " - " + code.end_time,
                        code.effective_date,
                        code.expiration_date || "No Expiration",
                        test && test.door.programming_status !== "Pending"
                            ? pilotStatusLabel(test)
                            : code.status === "Pending"
                                ? "Pending - Inactive" : code.status
                    ].forEach(value => {
                        row.insertCell().textContent = value ?? "";
                    });

                    row.cells[6].className =
                        code.status === "Revoked"
                            ? "management-revoked"
                            : test && test.door.programming_status === "Uncertain"
                                ? "management-error"
                                : test && ["Programmed", "Removed"].includes(
                                    test.door.programming_status)
                                    ? "management-success" : "management-pending";

                    const actions = row.insertCell();

                    if (
                        code.status === "Pending"
                        && !code.enabled
                        && code.doors.every(
                            door =>
                                door.programming_status === "Pending"
                        )
                    ) {
                        const controls = document.createElement("div");

                        controls.className = "management-actions";

                        const editButton =
                            document.createElement("button");

                        editButton.type = "button";
                        editButton.textContent = "Edit";

                        editButton.addEventListener("click", () => {
                            editManagementCode(code);
                        });

                        const revokeButton =
                            document.createElement("button");

                        revokeButton.type = "button";
                        revokeButton.textContent = "Revoke";
                        revokeButton.className = "management-revoke";

                        revokeButton.addEventListener("click", () => {
                            revokeManagementCode(code);
                        });

                        controls.appendChild(editButton);
                        controls.appendChild(revokeButton);

                        actions.appendChild(controls);
                    } else if (!test && !code.code_name.trim().toUpperCase().startsWith("TEST ") &&
                        ["Active", "Review"].includes(code.status)) {
                        const manage = document.createElement("button");
                        manage.type = "button";
                        manage.textContent = "Manage Access";
                        manage.addEventListener("click", () => {
                            managementScheduleElement("select").value = String(code.id);
                            loadManagementSchedule();
                            document.getElementById("management-schedule-card")
                                .scrollIntoView({behavior: "smooth", block: "start"});
                        });
                        actions.appendChild(manage);
                    } else {
                        actions.textContent = test
                            ? "Use test controls above" : "—";
                    }
                });

                container.appendChild(table);
            }

            content.hidden = false;
            message.hidden = true;
            return true;

        } catch (error) {
            renderManagementPilot([]);
            renderManagementScheduleOptions([]);
            content.hidden = true;
            message.hidden = false;
            message.textContent = "Unable to load management codes.";
            return false;
        }
    }

    setManagementDefaultDate();
    updateManagementSchedule();
    loadManagementCodes();
</script>
        </body>
        </html>
        """
        
        from auth import create_csrf_token
        from http.cookies import SimpleCookie

        logout_csrf_token = create_csrf_token()

        html = html.replace(
            "{{CSRF_TOKEN}}",
            logout_csrf_token
        )

        logout_cookie = SimpleCookie()
        logout_cookie["gam_csrf"] = logout_csrf_token
        logout_cookie["gam_csrf"]["path"] = "/"
        logout_cookie["gam_csrf"]["httponly"] = True
        logout_cookie["gam_csrf"]["samesite"] = "Strict"

        data = html.encode("utf-8")
        self.send_response(200)
        
        self.send_header(
            "Set-Cookie",
            logout_cookie["gam_csrf"].OutputString()
        )
        self.send_header("Cache-Control", "no-store")

        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    initialize_database()
    initialize_checkout_tracking()
    initialize_management_runtime()

    from auth import create_staff_user

    try:
        admin_username, admin_password = get_admin_settings()
    except (OSError, ValueError):
        admin_username, admin_password = "", ""

    if admin_username and admin_password:
        with get_connection() as connection:
            existing = connection.execute(
                "SELECT id FROM staff_users WHERE username = ?",
                (admin_username,)
            ).fetchone()

        if existing is None:
            create_staff_user(
                admin_username,
                admin_password,
                role="admin"
            )
            print("Initial administrator account created.", flush=True)

    server = HTTPServer((HOST, PORT), GuestAccessHandler)
    if guest_jobs.start_checkout_scheduler():
        print("Automatic checkout cleanup enabled.", flush=True)
    else:
        print("Automatic checkout cleanup disabled.", flush=True)
    management_renewal.start()
    print("Management renewal scheduler started; live renewal enabled:",
          management_renewal.snapshot()["live_renewal_enabled"], flush=True)
    print(f"Guest Access Manager listening on port {PORT}", flush=True)
    try:
        server.serve_forever()
    finally:
        management_renewal.stop()
        server.server_close()
