
import os
import sqlite3

DB_PATH = os.environ.get(
    "GUEST_ACCESS_DB",
    "/data/guest_access.db"
)

def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS reservations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reservation_number TEXT NOT NULL UNIQUE,
                guest_name TEXT NOT NULL,
                guest_email TEXT NOT NULL,
                checkin TEXT NOT NULL,
                checkout TEXT NOT NULL,
                room TEXT,
                pin TEXT,
                status TEXT NOT NULL DEFAULT 'Pending',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Add room column to existing databases.
        columns = [
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(reservations)"
            )
        ]

        if "room" not in columns:
            connection.execute(
                "ALTER TABLE reservations ADD COLUMN room TEXT"
            )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS reservation_doors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reservation_id INTEGER NOT NULL,
                door_id TEXT NOT NULL,
                programming_status TEXT NOT NULL DEFAULT 'Pending',
                UNIQUE(reservation_id, door_id),
                FOREIGN KEY(reservation_id)
                    REFERENCES reservations(id)
                    ON DELETE CASCADE
            )
        """)
        
        connection.execute("""
            CREATE TABLE IF NOT EXISTS access_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reservation_id INTEGER,
                door_id TEXT,
                event_type TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(reservation_id)
                    REFERENCES reservations(id)
            )
        """)
        
        connection.execute("""
            CREATE TABLE IF NOT EXISTS staff_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'frontdesk',
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS staff_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id)
                    REFERENCES staff_users(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                attempted_at INTEGER NOT NULL,
                successful INTEGER NOT NULL DEFAULT 0
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
                idx_login_attempts_lookup
            ON login_attempts
                (username, source_ip, attempted_at)
        """)


        connection.execute("""
            CREATE TABLE IF NOT EXISTS suites (
                suite_id TEXT PRIMARY KEY,
                building TEXT NOT NULL,
                floor INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS rooms (
                room_id TEXT PRIMARY KEY,
                suite_id TEXT NOT NULL,
                room_number INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                UNIQUE(suite_id, room_number),
                FOREIGN KEY(suite_id)
                    REFERENCES suites(suite_id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS doors (
                door_id TEXT PRIMARY KEY,
                suite_id TEXT NOT NULL,
                door_name TEXT NOT NULL,
                entity_id TEXT NOT NULL UNIQUE,
                door_type TEXT NOT NULL
                    CHECK(door_type IN ('private', 'common')),
                enabled INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(suite_id)
                    REFERENCES suites(suite_id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS room_doors (
                room_id TEXT NOT NULL,
                door_id TEXT NOT NULL,
                PRIMARY KEY(room_id, door_id),
                FOREIGN KEY(room_id)
                    REFERENCES rooms(room_id),
                FOREIGN KEY(door_id)
                    REFERENCES doors(door_id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS reservation_rooms (
                reservation_id INTEGER NOT NULL,
                room_id TEXT NOT NULL,
                PRIMARY KEY(reservation_id, room_id),
                FOREIGN KEY(reservation_id)
                    REFERENCES reservations(id)
                    ON DELETE CASCADE,
                FOREIGN KEY(room_id)
                    REFERENCES rooms(room_id)
            )
        """)

        suite_ids = (
            "A101", "A102", "A201", "A202",
            "B101", "B102", "B201", "B202"
        )

        for suite_id in suite_ids:
            connection.execute("""
                INSERT OR IGNORE INTO suites
                (suite_id, building, floor)
                VALUES (?, ?, ?)
            """, (
                suite_id,
                suite_id[0],
                int(suite_id[1])
            ))

        for suite_id in suite_ids:
            for room_number in range(1, 5):
                room_id = f"{suite_id}-{room_number}"

                connection.execute("""
                    INSERT OR IGNORE INTO rooms
                    (room_id, suite_id, room_number)
                    VALUES (?, ?, ?)
                """, (
                    room_id,
                    suite_id,
                    room_number
                ))

        for suite_id in suite_ids:
            door_names = ["Main", "1", "2", "3", "4"]

            if suite_id[1] == "1":
                door_names.extend(["3 out", "4 out"])

            for door_name in door_names:
                suffix = door_name.lower().replace(" ", "_")
                door_id = f"{suite_id}_{suffix}"
                entity_id = f"lock.{door_id.lower()}"

                door_type = (
                    "common" if door_name == "Main"
                    else "private"
                )

                connection.execute("""
                    INSERT OR IGNORE INTO doors
                    (door_id, suite_id, door_name,
                     entity_id, door_type)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    door_id,
                    suite_id,
                    door_name,
                    entity_id,
                    door_type
                ))

        for suite_id in suite_ids:
            for room_number in range(1, 5):
                room_id = f"{suite_id}-{room_number}"

                assigned_doors = [
                    f"{suite_id}_main",
                    f"{suite_id}_{room_number}"
                ]

                if (
                    suite_id[1] == "1"
                    and room_number in (3, 4)
                ):
                    assigned_doors.append(
                        f"{suite_id}_{room_number}_out"
                    )

                for door_id in assigned_doors:
                    connection.execute("""
                        INSERT OR IGNORE INTO room_doors
                        (room_id, door_id)
                        VALUES (?, ?)
                    """, (
                        room_id,
                        door_id
                    ))

from datetime import datetime

def save_reservation(
    reservation_number,
    guest_name,
    guest_email,
    checkin,
    checkout,
    doors
):
    reservation_number = reservation_number.strip()
    guest_name = guest_name.strip()
    guest_email = guest_email.strip()

    if not reservation_number or not guest_name or not guest_email:
        raise ValueError("Reservation number, guest name, and email are required.")

    if (
        "@" not in guest_email
        or guest_email.startswith("@")
        or guest_email.endswith("@")
    ):
        raise ValueError("Enter a valid guest email address.")

    try:
        start = datetime.fromisoformat(checkin)
        end = datetime.fromisoformat(checkout)
    except (ValueError, TypeError):
        raise ValueError("Invalid check-in or checkout date.")

    if end <= start:
        raise ValueError("Checkout must be after check-in.")

    doors = list(dict.fromkeys(doors))

    if not doors:
        raise ValueError("Select at least one room.")

    # Only A101 is configured during the pilot.
    allowed_doors = {"A101"}

    if any(door not in allowed_doors for door in doors):
        raise ValueError("An assigned room is not configured.")

    with get_connection() as connection:
        existing = connection.execute(
            "SELECT id FROM reservations WHERE reservation_number = ?",
            (reservation_number,)
        ).fetchone()

        if existing:
            raise ValueError("This reservation number already exists.")

        cursor = connection.execute(
            """
            INSERT INTO reservations
            (reservation_number, guest_name, guest_email,
             checkin, checkout, status)
            VALUES (?, ?, ?, ?, ?, 'Pending')
            """,
            (
                reservation_number,
                guest_name,
                guest_email,
                checkin,
                checkout
            )
        )

        reservation_id = cursor.lastrowid

        for door in doors:
            connection.execute(
                """
                INSERT INTO reservation_doors
                (reservation_id, door_id)
                VALUES (?, ?)
                """,
                (reservation_id, door)
            )

    return reservation_id

def save_reservation(reservation_number, guest_name, guest_email,
                     checkin, checkout, room):
    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO reservations
            (reservation_number, guest_name, guest_email,
             checkin, checkout, room)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (reservation_number, guest_name, guest_email,
             checkin, checkout, room)
        )
        return cursor.lastrowid

def get_reservations():
    connection = get_connection()
    try:
        rows = connection.execute("""
            SELECT
                id,
                reservation_number,
                guest_name,
                guest_email,
                room,
                checkin,
                checkout,
                status
            FROM reservations
            ORDER BY checkin ASC
        """).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()

def cancel_reservation(reservation_id):
    connection = get_connection()

    try:
        with connection:
            cursor = connection.execute("""
                UPDATE reservations
                SET status = 'Cancelled'
                WHERE id = ?
                AND status = 'Pending'
                AND pin IS NULL
            """, (reservation_id,))

            return cursor.rowcount == 1
    finally:
        connection.close()

def update_reservation(
    reservation_id,
    reservation_number,
    guest_name,
    guest_email,
    checkin,
    checkout,
    room
):
    connection = get_connection()

    try:
        with connection:
            cursor = connection.execute("""
                UPDATE reservations
                SET reservation_number = ?,
                    guest_name = ?,
                    guest_email = ?,
                    checkin = ?,
                    checkout = ?,
                    room = ?
                WHERE id = ?
                AND status = 'Pending'
                AND pin IS NULL
            """, (
                reservation_number,
                guest_name,
                guest_email,
                checkin,
                checkout,
                room,
                reservation_id
            ))

            return cursor.rowcount == 1
    finally:
        connection.close()

def has_reservation_conflict(
    room,
    checkin,
    checkout,
    exclude_id=None
):
    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT id
            FROM reservations
            WHERE room = ?
            AND status NOT IN ('Cancelled', 'Completed')
            AND checkin < ?
            AND checkout > ?
            AND (? IS NULL OR id != ?)
            LIMIT 1
        """, (
            room,
            checkout,
            checkin,
            exclude_id,
            exclude_id
        )).fetchone()

        return row is not None
    finally:
        connection.close()

def get_configuration_summary():
    connection = get_connection()

    try:
        return {
            "suites": connection.execute(
                "SELECT COUNT(*) FROM suites"
            ).fetchone()[0],
            "rooms": connection.execute(
                "SELECT COUNT(*) FROM rooms"
            ).fetchone()[0],
            "doors": connection.execute(
                "SELECT COUNT(*) FROM doors"
            ).fetchone()[0],
            "room_door_mappings": connection.execute(
                "SELECT COUNT(*) FROM room_doors"
            ).fetchone()[0],
            "enabled_doors": connection.execute(
                "SELECT COUNT(*) FROM doors WHERE enabled = 1"
            ).fetchone()[0]
        }
    finally:
        connection.close()

def get_rooms():
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT
                r.room_id,
                r.suite_id,
                r.room_number,
                r.enabled,
                s.building,
                s.floor
            FROM rooms AS r
            JOIN suites AS s
                ON s.suite_id = r.suite_id
            WHERE r.enabled = 1
            AND s.enabled = 1
            ORDER BY
                s.building,
                s.floor,
                r.suite_id,
                r.room_number
        """).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()
