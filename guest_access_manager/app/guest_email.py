"""Authoritative guest confirmation template and safe, no-delivery previews.

This release has no email transport, no PIN reads, and no automatic email
side effects. The same template can be used by the future verified sender.
"""
from datetime import datetime, time, timedelta
from email.headerregistry import Address
from email.errors import HeaderParseError

import database as db
from access_service import _local_datetime, _property_zone

PROPERTY_NAME = "Squire Creek Country Club"
PIN_PLACEHOLDER = "[4-digit PIN inserted after lock verification]"
EMAIL_DELIVERY_ENABLED = False
AUTOMATIC_EMAIL_ENABLED = False


def _single_address(value):
    """Accept one plain address, not a list, display name or header."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 254 or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    try:
        address = Address(addr_spec=value)
    except (ValueError, TypeError, HeaderParseError, IndexError):
        return None
    if not address.username or not address.domain or address.addr_spec != value:
        return None
    return address.addr_spec


def _header_text(value):
    # Never allow reservation numbers to inject email headers.
    return " ".join(str(value).split())


def _format_local(value):
    hour = value.strftime("%I").lstrip("0")
    return (
        value.strftime("%A, %B ") + str(value.day) +
        value.strftime(", %Y at ") + hour +
        value.strftime(":%M %p ") + (value.tzname() or "Central Time")
    )


def _room_label(room_id):
    suite, separator, number = room_id.rpartition("-")
    if separator and number in ("1", "2", "3", "4"):
        return f"{suite} — Room {number}"
    return room_id


def _render_confirmation(name, reservation_number, rooms, start, end, pin_text):
    """One template for previews and eventual verified delivery."""
    reservation_number = _header_text(reservation_number)
    guest_name = _header_text(name)
    room_lines = "\n".join("  • " + _room_label(room) for room in rooms)
    if not room_lines:
        room_lines = "  [No assigned rooms — review reservation]"
    return {
        "subject": f"Your stay at {PROPERTY_NAME} | Reservation {reservation_number}",
        "body": (
            f"Hello {guest_name or 'Guest'},\n\n"
            f"We look forward to welcoming you to {PROPERTY_NAME}. "
            f"Here are the details for your stay.\n\n"
            f"Reservation: {reservation_number}\n"
            f"Rooms:\n{room_lines}\n\n"
            f"Check-in: {_format_local(start)}\n"
            f"Checkout: {_format_local(end)}\n\n"
            f"Your door access PIN: {pin_text}\n\n"
            "Use the same PIN at your assigned suite entrance and room doors, "
            "including any assigned outside entrance. Access is limited to "
            "your confirmed check-in and checkout times. Please keep your PIN private.\n\n"
            "We look forward to your visit. If you need assistance with your "
            "reservation or door access, please contact Guest Services.\n\n"
            f"Guest Services\n{PROPERTY_NAME}"
        ),
    }


def get_guest_email_preview(reservation_id):
    """Read the current saved reservation, never the PIN or a recipient override."""
    conn = db.get_connection()
    try:
        with conn:
            conn.execute("BEGIN")
            row = conn.execute("""
                SELECT id, reservation_number, guest_name, guest_email,
                       checkin, checkout, status
                FROM reservations WHERE id = ?
            """, (reservation_id,)).fetchone()
            if row is None:
                raise ValueError("Reservation not found")
            rooms = [
                item["room_id"] for item in conn.execute("""
                    SELECT room_id FROM reservation_rooms
                    WHERE reservation_id = ? ORDER BY room_id
                """, (reservation_id,))
            ]
    finally:
        conn.close()

    zone = _property_zone()
    start = _local_datetime(row["checkin"], zone).astimezone(zone)
    end = _local_datetime(row["checkout"], zone).astimezone(zone)
    if end <= start:
        raise ValueError("Invalid reservation dates")
    recipient = _single_address(row["guest_email"])
    if row["status"] in ("Cancelled", "Completed"):
        reason = "Reservation closed — email delivery is not available"
    elif end <= datetime.now(zone):
        reason = "Access window has ended — do not issue or email a guest PIN"
    elif not recipient:
        reason = "Enter a valid guest email address in the reservation"
    elif not rooms:
        reason = "Assign rooms before preparing a guest confirmation"
    else:
        reason = "Microsoft 365 is not connected. The actual PIN is withheld."
    return {
        "available": True,
        "property_name": PROPERTY_NAME,
        "to": recipient or "",
        "recipient_valid": bool(recipient),
        "preview_only": True,
        "delivery_enabled": EMAIL_DELIVERY_ENABLED,
        "automatic_enabled": AUTOMATIC_EMAIL_ENABLED,
        "message": reason,
        **_render_confirmation(row["guest_name"], row["reservation_number"],
                               rooms, start, end, PIN_PLACEHOLDER)
    }


def sample_email():
    """Fictional demonstration only; no guest information or usable PIN."""
    zone = _property_zone()
    arrival = datetime.now(zone).date() + timedelta(days=7)
    departure = arrival + timedelta(days=2)
    start = datetime.combine(arrival, time(14, 30), tzinfo=zone)
    end = datetime.combine(departure, time(11, 30), tzinfo=zone)
    message = _render_confirmation(
        "Sample Guest", "EXAMPLE-001", ["A101-2", "A101-4"], start, end,
        "[EXAMPLE: 0000 — not an issued PIN]"
    )
    return {
        "subject": "[TEST] " + message["subject"],
        "body": (
            "TEST EMAIL — fictional reservation; no access has been programmed.\n\n"
            + message["body"]
        ),
    }
