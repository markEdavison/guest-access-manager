
import os
import sqlite3
import secrets

from pin_security import (
    initialize_pin_security,
    encrypt_pin,
    decrypt_pin,
    get_pin_lookup,
    generate_pin,
    validate_pin,
    ENCRYPTION_KEY_PATH,
    LOOKUP_KEY_PATH
)
DB_PATH = os.environ.get(
    "GUEST_ACCESS_DB",
    "/data/guest_access.db"
)

def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA secure_delete = ON")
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
            CREATE TABLE IF NOT EXISTS management_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code_name TEXT NOT NULL,
                pin TEXT NOT NULL,
                allowed_days TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7',
                all_day INTEGER NOT NULL DEFAULT 1,
                start_time TEXT,
                end_time TEXT,
                effective_date TEXT NOT NULL,
                expiration_date TEXT,
                enabled INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'Pending',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS management_code_doors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                management_code_id INTEGER NOT NULL,
                door_id TEXT NOT NULL,
                programming_status TEXT NOT NULL DEFAULT 'Pending',
                UNIQUE(management_code_id, door_id),
                FOREIGN KEY(management_code_id)
                    REFERENCES management_codes(id)
                    ON DELETE CASCADE,
                FOREIGN KEY(door_id)
                    REFERENCES doors(door_id)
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
                door_names.extend(["2 out", "4 out"])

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
                    and room_number in (2, 4)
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

        # Correct first-floor outside doors from Room 3 to Room 2.
        for suite_id in ("A101", "A102", "B101", "B102"):
            old_door = f"{suite_id}_3_out"
            new_door = f"{suite_id}_2_out"

            obsolete_door = connection.execute("""
                SELECT 1 FROM doors
                WHERE door_id = ?
            """, (old_door,)).fetchone()

            if obsolete_door is None:
                continue
            # Do not remove a lock that has been enabled.
            enabled = connection.execute("""
                SELECT enabled FROM doors
                WHERE door_id = ?
            """, (old_door,)).fetchone()

            if enabled and enabled[0]:
                raise RuntimeError(
                    f"Migration blocked: {old_door} is enabled"
                )

            # Protect reservations with existing programmed access.
            protected = connection.execute("""
                SELECT r.id
                FROM reservations AS r
                JOIN reservation_rooms AS rr
                    ON rr.reservation_id = r.id
                WHERE rr.room_id IN (?, ?)
                AND r.status NOT IN ('Cancelled', 'Completed')
                AND (
                    r.status != 'Pending'
                    OR r.pin IS NOT NULL
                    OR EXISTS (
                        SELECT 1 FROM reservation_doors AS rd
                        WHERE rd.reservation_id = r.id
                        AND rd.programming_status != 'Pending'
                    )
                )
                LIMIT 1
            """, (
                f"{suite_id}-2",
                f"{suite_id}-3"
            )).fetchone()

            if protected:
                raise RuntimeError(
                    f"Migration blocked: protected reservation in {suite_id}"
                )

            # Remove obsolete Room 3 outside door mapping.
            connection.execute("""
                DELETE FROM room_doors
                WHERE door_id = ?
            """, (old_door,))

            # Remove obsolete door from pending reservations.
            connection.execute("""
                DELETE FROM reservation_doors
                WHERE door_id = ?
                AND programming_status = 'Pending'
                AND reservation_id IN (
                    SELECT id FROM reservations
                    WHERE status = 'Pending'
                    AND pin IS NULL
                )
            """, (old_door,))

            # Add Room 2 outside door to pending reservations.
            connection.execute("""
                INSERT OR IGNORE INTO reservation_doors
                    (reservation_id, door_id)
                SELECT r.id, ?
                FROM reservations AS r
                JOIN reservation_rooms AS rr
                    ON rr.reservation_id = r.id
                WHERE rr.room_id = ?
                AND r.status = 'Pending'
                AND r.pin IS NULL
            """, (
                new_door,
                f"{suite_id}-2"
            ))

            # Remove obsolete configured lock.
            connection.execute("""
                DELETE FROM doors
                WHERE door_id = ?
            """, (old_door,))
        # Remove incorrect Room 3 outside doors.
        for suite_id in ("A101", "A102", "B101", "B102"):
            old_door = f"{suite_id}_3_out"

            connection.execute("""
                DELETE FROM room_doors
                WHERE door_id = ?
            """, (old_door,))

            connection.execute("""
                DELETE FROM doors
                WHERE door_id = ?
                AND enabled = 0
            """, (old_door,))
            
        migrate_pin_storage(connection)
        migrate_access_tracking(connection)


def migrate_pin_storage(connection):
    tables = ("reservations", "management_codes")

    for table in tables:
        columns = [
            row[1]
            for row in connection.execute(
                f"PRAGMA table_info({table})"
            )
        ]

        if "pin_lookup" not in columns:
            connection.execute(
                f"ALTER TABLE {table} "
                "ADD COLUMN pin_lookup TEXT"
            )

    # Never replace missing keys when encrypted PINs exist.
    encrypted_records = False

    for table in tables:
        existing = connection.execute(f"""
            SELECT 1
            FROM {table}
            WHERE pin_lookup IS NOT NULL
            LIMIT 1
        """).fetchone()

        if existing:
            encrypted_records = True

    if encrypted_records:
        if (
            not ENCRYPTION_KEY_PATH.is_file()
            or not LOOKUP_KEY_PATH.is_file()
        ):
            raise RuntimeError(
                "PIN security keys are missing. "
                "Restore the original keys from backup."
            )

    initialize_pin_security()

    for table in tables:
        rows = connection.execute(f"""
            SELECT id, pin, pin_lookup
            FROM {table}
            WHERE pin IS NOT NULL
            AND pin != ''
        """).fetchall()

        for row in rows:
            if row["pin_lookup"] is not None:
                try:
                    plaintext = decrypt_pin(row["pin"])

                    expected_lookup = get_pin_lookup(
                        plaintext
                    )

                    if expected_lookup != row["pin_lookup"]:
                        raise ValueError("PIN lookup mismatch")

                except Exception:
                    raise RuntimeError(
                        "Stored PIN verification failed. "
                        "Check the PIN security keys."
                    ) from None

                continue

            try:
                plaintext = row["pin"]

                encrypted = encrypt_pin(plaintext)
                lookup = get_pin_lookup(plaintext)

            except Exception:
                raise RuntimeError(
                    f"PIN migration failed in {table}, "
                    f"record {row['id']}"
                ) from None

            connection.execute(f"""
                UPDATE {table}
                SET pin = ?,
                    pin_lookup = ?
                WHERE id = ?
            """, (
                encrypted,
                lookup,
                row["id"]
            ))

        connection.execute(f"""
            CREATE INDEX IF NOT EXISTS
                idx_{table}_pin_lookup
            ON {table}(pin_lookup)
        """)


from datetime import datetime

def save_reservation(
    reservation_number,
    guest_name,
    guest_email,
    checkin,
    checkout,
    selected_rooms
):
    selected_rooms = list(dict.fromkeys(selected_rooms))

    if not selected_rooms or len(selected_rooms) > 32:
        raise ValueError("Select between 1 and 32 rooms.")

    connection = get_connection()

    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")

            valid_rooms = {
                row[0] for row in connection.execute("""
                    SELECT r.room_id
                    FROM rooms AS r
                    JOIN suites AS s
                        ON s.suite_id = r.suite_id
                    WHERE r.enabled = 1
                    AND s.enabled = 1
                """)
            }

            if any(
                room not in valid_rooms
                for room in selected_rooms
            ):
                raise ValueError("Invalid room selection.")

            conflict = has_reservation_conflict(
                connection,
                selected_rooms,
                checkin,
                checkout
            )

            if conflict:
                raise ValueError(
                    f"Room {conflict} is already reserved."
                )

            required_doors = get_required_doors(
                connection,
                selected_rooms
            )

            cursor = connection.execute("""
                INSERT INTO reservations
                (reservation_number, guest_name, guest_email,
                 checkin, checkout, status)
                VALUES (?, ?, ?, ?, ?, 'Pending')
            """, (
                reservation_number,
                guest_name,
                guest_email,
                checkin,
                checkout
            ))

            reservation_id = cursor.lastrowid

            for room_id in selected_rooms:
                connection.execute("""
                    INSERT INTO reservation_rooms
                    (reservation_id, room_id)
                    VALUES (?, ?)
                """, (reservation_id, room_id))

            for door_id in required_doors:
                connection.execute("""
                    INSERT INTO reservation_doors
                    (reservation_id, door_id)
                    VALUES (?, ?)
                """, (reservation_id, door_id))

        return reservation_id

    finally:
        connection.close()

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

        reservations = []

        for row in rows:
            reservation = dict(row)

            assigned_rooms = connection.execute("""
                SELECT room_id
                FROM reservation_rooms
                WHERE reservation_id = ?
                ORDER BY room_id
            """, (reservation["id"],)).fetchall()

            reservation["rooms"] = [
                item[0] for item in assigned_rooms
            ]

            reservation["door_count"] = connection.execute("""
                SELECT COUNT(*)
                FROM reservation_doors
                WHERE reservation_id = ?
            """, (reservation["id"],)).fetchone()[0]

            reservations.append(reservation)

        return reservations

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
                AND NOT EXISTS (
                    SELECT 1 FROM reservation_doors AS rd
                    WHERE rd.reservation_id = reservations.id
                    AND (
                        rd.programming_status != 'Pending'
                        OR rd.schlage_code_id IS NOT NULL
                    )
                )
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
    selected_rooms
):
    selected_rooms = list(dict.fromkeys(selected_rooms))

    if not selected_rooms or len(selected_rooms) > 32:
        raise ValueError("Select between 1 and 32 rooms.")

    connection = get_connection()

    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")

            existing = connection.execute("""
                SELECT id
                FROM reservations
                WHERE id = ?
                AND status = 'Pending'
                AND pin IS NULL
            """, (reservation_id,)).fetchone()

            if not existing:
                return False

            valid_rooms = {
                row[0] for row in connection.execute("""
                    SELECT r.room_id
                    FROM rooms AS r
                    JOIN suites AS s
                        ON s.suite_id = r.suite_id
                    WHERE r.enabled = 1
                    AND s.enabled = 1
                """)
            }

            if any(
                room not in valid_rooms
                for room in selected_rooms
            ):
                raise ValueError("Invalid room selection.")

            conflict = has_reservation_conflict(
                connection,
                selected_rooms,
                checkin,
                checkout,
                exclude_id=reservation_id
            )

            if conflict:
                raise ValueError(
                    f"Room {conflict} is already reserved."
                )

            required_doors = get_required_doors(
                connection,
                selected_rooms
            )

            programmed = connection.execute("""
                SELECT id
                FROM reservation_doors
                WHERE reservation_id = ?
                AND programming_status != 'Pending'
                LIMIT 1
            """, (reservation_id,)).fetchone()

            if programmed:
                return False

            connection.execute("""
                UPDATE reservations
                SET reservation_number = ?,
                    guest_name = ?,
                    guest_email = ?,
                    checkin = ?,
                    checkout = ?,
                    room = NULL
                WHERE id = ?
            """, (
                reservation_number,
                guest_name,
                guest_email,
                checkin,
                checkout,
                reservation_id
            ))

            connection.execute("""
                DELETE FROM reservation_rooms
                WHERE reservation_id = ?
            """, (reservation_id,))

            connection.execute("""
                DELETE FROM reservation_doors
                WHERE reservation_id = ?
            """, (reservation_id,))

            for room_id in selected_rooms:
                connection.execute("""
                    INSERT INTO reservation_rooms
                    (reservation_id, room_id)
                    VALUES (?, ?)
                """, (reservation_id, room_id))

            for door_id in required_doors:
                connection.execute("""
                    INSERT INTO reservation_doors
                    (reservation_id, door_id)
                    VALUES (?, ?)
                """, (reservation_id, door_id))

            return True

    finally:
        connection.close()

def has_reservation_conflict(
    connection,
    selected_rooms,
    checkin,
    checkout,
    exclude_id=None
):
    if not selected_rooms:
        raise ValueError("Select at least one room.")

    placeholders = ",".join("?" for _ in selected_rooms)

    row = connection.execute(f"""
        SELECT rr.room_id
        FROM reservation_rooms AS rr
        JOIN reservations AS r
            ON r.id = rr.reservation_id
        WHERE rr.room_id IN ({placeholders})
        AND r.status NOT IN ('Cancelled', 'Completed')
        AND julianday(r.checkin) < julianday(?)
        AND julianday(r.checkout) > julianday(?)
        AND (? IS NULL OR r.id != ?)
        LIMIT 1
    """, (
        *selected_rooms,
        checkout,
        checkin,
        exclude_id,
        exclude_id
    )).fetchone()

    return row[0] if row else None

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

def get_required_doors(connection, selected_rooms):
    if not selected_rooms:
        raise ValueError("Select at least one room.")

    placeholders = ",".join("?" for _ in selected_rooms)

    rows = connection.execute(f"""
        SELECT DISTINCT d.door_id
        FROM room_doors AS rd
        JOIN doors AS d
            ON d.door_id = rd.door_id
        WHERE rd.room_id IN ({placeholders})
        ORDER BY d.door_id
    """, selected_rooms).fetchall()

    if not rows:
        raise ValueError("No doors configured for selected rooms.")

    return [row[0] for row in rows]
def get_doors():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT
                d.door_id,
                d.suite_id,
                d.door_name,
                d.entity_id,
                d.door_type,
                d.enabled,
                s.building,
                s.floor
            FROM doors AS d
            JOIN suites AS s
                ON s.suite_id = d.suite_id
            ORDER BY
                s.building,
                s.floor,
                d.suite_id,
                CASE
                    WHEN d.door_type = 'common' THEN 0
                    ELSE 1
                END,
                d.door_name
        """).fetchall()

        return [dict(row) for row in rows]
def set_door_enabled(door_id, enabled):
    if not isinstance(enabled, bool):
        raise ValueError("Invalid enabled status")

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        door = connection.execute("""
            SELECT door_id, enabled
            FROM doors
            WHERE door_id = ?
        """, (door_id,)).fetchone()

        if door is None:
            raise ValueError("Lock not found")

        if not enabled:
            active_access = connection.execute("""
                SELECT 1
                FROM reservation_doors AS rd
                JOIN reservations AS r ON r.id = rd.reservation_id
                WHERE rd.door_id = ?
                AND (
                    rd.programming_status NOT IN ('Pending', 'Removed')
                    OR (
                        rd.programming_status != 'Removed'
                        AND rd.schlage_code_id IS NOT NULL
                    )
                    OR (
                        r.pin IS NOT NULL
                        AND r.status NOT IN ('Cancelled', 'Completed')
                        AND rd.programming_status != 'Removed'
                    )
                    OR r.status IN ('Active', 'Preparing', 'Scheduled', 'Review', 'Removing')
                )
                UNION ALL
                SELECT 1
                FROM management_code_doors AS md
                JOIN management_codes AS m
                    ON m.id = md.management_code_id
                WHERE md.door_id = ?
                AND (
                    md.programming_status NOT IN ('Pending', 'Removed')
                    OR (
                        md.programming_status != 'Removed'
                        AND md.schlage_code_id IS NOT NULL
                    )
                    OR m.enabled = 1
                    OR m.status = 'Active'
                )
                LIMIT 1
            """, (door_id, door_id)).fetchone()

            if active_access:
                raise ValueError(
                    "Cannot disable a lock with active or unresolved access"
                )

        connection.execute("""
            UPDATE doors
            SET enabled = ?
            WHERE door_id = ?
        """, (int(enabled), door_id))

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
def get_management_codes():
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT
                id,
                code_name,
                allowed_days,
                all_day,
                start_time,
                end_time,
                effective_date,
                expiration_date,
                enabled,
                status,
                created_at,
                updated_at
            FROM management_codes
            ORDER BY
                CASE WHEN status = 'Revoked' THEN 1 ELSE 0 END,
                code_name COLLATE NOCASE
        """).fetchall()

        codes = []

        for row in rows:
            code = dict(row)

            doors = connection.execute("""
                SELECT door_id, programming_status
                FROM management_code_doors
                WHERE management_code_id = ?
                ORDER BY door_id
            """, (code["id"],)).fetchall()

            code["doors"] = [dict(door) for door in doors]
            code["door_count"] = len(doors)

            codes.append(code)

        return codes

    finally:
        connection.close()
        
def validate_management_code(
    code_name,
    pin,
    allowed_days,
    all_day,
    start_time,
    end_time,
    effective_date,
    expiration_date,
    selected_doors
):
    import re
    from datetime import date, time

    code_name = code_name.strip()
    pin = pin.strip()

    if not code_name or len(code_name) > 100:
        raise ValueError("Enter a valid code name")

    if not re.fullmatch(r"[0-9]{4}", pin):
        raise ValueError("PIN must contain exactly four digits")

    allowed_days = sorted(set(allowed_days))

    if not allowed_days or any(
        day not in ("1", "2", "3", "4", "5", "6", "7")
        for day in allowed_days
    ):
        raise ValueError("Select at least one valid weekday")

    selected_doors = sorted(set(selected_doors))

    if not selected_doors or len(selected_doors) > 48:
        raise ValueError("Select at least one valid door")

    try:
        effective = date.fromisoformat(effective_date)

        expiration = (
            date.fromisoformat(expiration_date)
            if expiration_date else None
        )
    except ValueError:
        raise ValueError("Invalid effective or expiration date")

    if expiration and expiration < effective:
        raise ValueError(
            "Expiration date cannot precede effective date"
        )

    if all_day:
        start_time = None
        end_time = None
    else:
        try:
            if not re.fullmatch(r"[0-9]{2}:[0-9]{2}", start_time or ""):
                raise ValueError

            if not re.fullmatch(r"[0-9]{2}:[0-9]{2}", end_time or ""):
                raise ValueError

            start = time.fromisoformat(start_time)
            end = time.fromisoformat(end_time)

        except ValueError:
            raise ValueError("Enter valid daily access hours")

        if end <= start:
            raise ValueError(
                "End time must be later than start time"
            )

    return {
        "code_name": code_name,
        "pin": pin,
        "allowed_days": ",".join(allowed_days),
        "all_day": int(all_day),
        "start_time": start_time,
        "end_time": end_time,
        "effective_date": effective.isoformat(),
        "expiration_date": (
            expiration.isoformat() if expiration else None
        ),
        "selected_doors": selected_doors
    }

def check_management_code_conflicts(
    connection,
    pin,
    selected_doors,
    exclude_id=None
):
    placeholders = ",".join(
        "?" for door in selected_doors
    )

    valid_doors = connection.execute(
        f"""
        SELECT door_id
        FROM doors
        WHERE door_id IN ({placeholders})
        """,
        selected_doors
    ).fetchall()

    if len(valid_doors) != len(selected_doors):
        raise ValueError(
            "One or more selected doors are invalid"
        )

    lookup = get_pin_lookup(pin)

    existing_code = connection.execute("""
        SELECT id
        FROM management_codes
        WHERE pin_lookup = ?
        AND status != 'Revoked'
        AND (? IS NULL OR id != ?)
        LIMIT 1
    """, (
        lookup,
        exclude_id,
        exclude_id
    )).fetchone()

    if existing_code:
        raise ValueError(
            "PIN is already assigned to another management code"
        )

    existing_guest = connection.execute("""
        SELECT id
        FROM reservations
        WHERE pin_lookup = ?
        AND (
            status NOT IN ('Cancelled', 'Completed')
            OR EXISTS (
                SELECT 1 FROM reservation_doors AS rd
                WHERE rd.reservation_id = reservations.id
                AND (
                    rd.programming_status NOT IN ('Pending', 'Removed')
                    OR (
                        rd.programming_status = 'Pending'
                        AND rd.schlage_code_id IS NOT NULL
                    )
                )
            )
        )
        LIMIT 1
    """, (lookup,)).fetchone()

    if existing_guest:
        raise ValueError(
            "PIN is already assigned to a guest reservation"
        )
        
def save_management_code(
    code_name,
    pin,
    allowed_days,
    all_day,
    start_time,
    end_time,
    effective_date,
    expiration_date,
    selected_doors
):
    data = validate_management_code(
        code_name,
        pin,
        allowed_days,
        all_day,
        start_time,
        end_time,
        effective_date,
        expiration_date,
        selected_doors
    )

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        check_management_code_conflicts(
            connection,
            data["pin"],
            data["selected_doors"]
        )

        cursor = connection.execute("""
            INSERT INTO management_codes (
                code_name,
                pin,
                pin_lookup,
                allowed_days,
                all_day,
                start_time,
                end_time,
                effective_date,
                expiration_date,
                enabled,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'Pending')
        """, (
            data["code_name"],
            encrypt_pin(data["pin"]),
            get_pin_lookup(data["pin"]),
            data["allowed_days"],
            data["all_day"],
            data["start_time"],
            data["end_time"],
            data["effective_date"],
            data["expiration_date"]
        ))
        code_id = cursor.lastrowid

        connection.executemany("""
            INSERT INTO management_code_doors (
                management_code_id,
                door_id
            )
            VALUES (?, ?)
        """, [
            (code_id, door_id)
            for door_id in data["selected_doors"]
        ])

        connection.commit()

        return code_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

def update_management_code(
    code_id,
    code_name,
    pin,
    allowed_days,
    all_day,
    start_time,
    end_time,
    effective_date,
    expiration_date,
    selected_doors
):
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        existing = connection.execute("""
            SELECT id, pin, enabled, status
            FROM management_codes
            WHERE id = ?
        """, (code_id,)).fetchone()

        if not existing:
            raise ValueError("Management code not found")

        if existing["status"] != "Pending" or existing["enabled"]:
            raise ValueError("Management code cannot be edited")

        programmed = connection.execute("""
            SELECT 1
            FROM management_code_doors
            WHERE management_code_id = ?
            AND programming_status != 'Pending'
            LIMIT 1
        """, (code_id,)).fetchone()

        if programmed:
            raise ValueError(
                "Cannot edit a programmed management code"
            )

        if not pin.strip():
            pin = decrypt_pin(existing["pin"])
            
        data = validate_management_code(
            code_name,
            pin,
            allowed_days,
            all_day,
            start_time,
            end_time,
            effective_date,
            expiration_date,
            selected_doors
        )

        check_management_code_conflicts(
            connection,
            data["pin"],
            data["selected_doors"],
            exclude_id=code_id
        )

        connection.execute("""
            UPDATE management_codes
            SET code_name = ?,
                pin = ?,
                pin_lookup = ?,
                allowed_days = ?,
                all_day = ?,
                start_time = ?,
                end_time = ?,
                effective_date = ?,
                expiration_date = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (
            data["code_name"],
            encrypt_pin(data["pin"]),
            get_pin_lookup(data["pin"]),
            data["allowed_days"],
            data["all_day"],
            data["start_time"],
            data["end_time"],
            data["effective_date"],
            data["expiration_date"],
            code_id
        ))
        
        connection.execute("""
            DELETE FROM management_code_doors
            WHERE management_code_id = ?
        """, (code_id,))

        connection.executemany("""
            INSERT INTO management_code_doors (
                management_code_id,
                door_id
            )
            VALUES (?, ?)
        """, [
            (code_id, door_id)
            for door_id in data["selected_doors"]
        ])

        connection.commit()

        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

def revoke_management_code(code_id):
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        existing = connection.execute("""
            SELECT id, enabled, status
            FROM management_codes
            WHERE id = ?
        """, (code_id,)).fetchone()

        if not existing:
            raise ValueError("Management code not found")

        if existing["status"] != "Pending" or existing["enabled"]:
            raise ValueError(
                "Management code cannot be revoked here"
            )

        programmed = connection.execute("""
            SELECT 1
            FROM management_code_doors
            WHERE management_code_id = ?
            AND programming_status != 'Pending'
            LIMIT 1
        """, (code_id,)).fetchone()

        if programmed:
            raise ValueError(
                "Physical lock access must be removed first"
            )

        connection.execute("""
            UPDATE management_codes
            SET enabled = 0,
                status = 'Revoked',
                pin = '',
                pin_lookup = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (code_id,))

        connection.commit()

        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
def get_management_code_pin(code_id):
    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT pin, pin_lookup
            FROM management_codes
            WHERE id = ?
            AND status != 'Revoked'
        """, (code_id,)).fetchone()

        if not row or not row["pin"]:
            raise ValueError(
                "Management PIN is not available"
            )

        pin = decrypt_pin(row["pin"])

        if get_pin_lookup(pin) != row["pin_lookup"]:
            raise RuntimeError(
                "Stored PIN verification failed"
            )

        return pin

    finally:
        connection.close()
        
def generate_unique_guest_pin(connection):
    for attempt in range(10000):
        pin = generate_pin()
        lookup = get_pin_lookup(pin)

        existing_guest = connection.execute("""
            SELECT 1
            FROM reservations
            WHERE pin_lookup = ?
            AND (
                status NOT IN ('Cancelled', 'Completed')
                OR EXISTS (
                    SELECT 1 FROM reservation_doors AS rd
                    WHERE rd.reservation_id = reservations.id
                    AND (
                        rd.programming_status NOT IN ('Pending', 'Removed')
                        OR (
                            rd.programming_status = 'Pending'
                            AND rd.schlage_code_id IS NOT NULL
                        )
                    )
                )
            )
            LIMIT 1
        """, (lookup,)).fetchone()

        if existing_guest:
            continue

        existing_management = connection.execute("""
            SELECT 1
            FROM management_codes
            WHERE pin_lookup = ?
            AND status != 'Revoked'
            LIMIT 1
        """, (lookup,)).fetchone()

        if existing_management:
            continue

        return pin

    raise RuntimeError(
        "Unable to allocate a unique guest PIN"
    )

# Persistent lock-operation tracking. These helpers are internal to the
# application. They never contact Home Assistant or send access codes.
_ACCESS_TABLES = {
    "guest": ("reservations", "reservation_doors", "reservation_id"),
    "management": (
        "management_codes",
        "management_code_doors",
        "management_code_id"
    ),
}


def _access_tables(kind):
    try:
        return _ACCESS_TABLES[kind]
    except (KeyError, TypeError):
        raise ValueError("Invalid access type") from None


def migrate_access_tracking(connection):
    """Upgrade existing databases without discarding reservations or codes."""
    columns_to_add = {
        "schlage_code_id": "TEXT",
        "programmed_at": "TEXT",
        "removed_at": "TEXT",
        "last_attempt_at": "TEXT",
        "attempt_count": "INTEGER NOT NULL DEFAULT 0",
        "last_error": "TEXT",
        "pin_verified": "INTEGER NOT NULL DEFAULT 0",
        "operation_id": "TEXT",
    }

    for _, table, _ in _ACCESS_TABLES.values():
        existing = {
            row[1] for row in connection.execute(
                f"PRAGMA table_info({table})"
            )
        }
        for column, definition in columns_to_add.items():
            if column not in existing:
                connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                )

        # A crash or restart may occur after a command reaches the lock
        # and before its result is saved. Do not assume success or failure.
        connection.execute(f"""
            UPDATE {table}
            SET programming_status = 'Uncertain',
                operation_id = NULL,
                last_error = 'Interrupted operation; verification required'
            WHERE programming_status IN ('Programming', 'Removing')
        """)

    # A guest preparation or removal may have reached some doors before
    # an interruption. Require an explicit recovery pass, not a new PIN.
    connection.execute("""
        UPDATE reservations
        SET status = 'Review'
        WHERE status IN ('Preparing', 'Removing')
    """)


def _access_doors(connection, kind, record_id):
    _, table, fk = _access_tables(kind)
    rows = connection.execute(f"""
        SELECT a.door_id, d.entity_id, d.enabled,
               a.programming_status, a.schlage_code_id,
               a.programmed_at, a.removed_at, a.last_attempt_at,
               a.attempt_count, a.last_error, a.pin_verified
        FROM {table} AS a
        LEFT JOIN doors AS d ON d.door_id = a.door_id
        WHERE a.{fk} = ?
        ORDER BY a.door_id
    """, (record_id,)).fetchall()
    return [dict(row) for row in rows]


def get_access_plan(kind, record_id):
    """Return access configuration and per-door status without any PIN."""
    parent, _, _ = _access_tables(kind)
    fields = (
        "reservation_number, checkin, checkout"
        if kind == "guest"
        else "code_name, allowed_days, all_day, start_time, end_time, "
             "effective_date, expiration_date, enabled"
    )
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN")
            row = connection.execute(f"""
                SELECT id, status, {fields},
                    (pin IS NOT NULL AND pin != '') AS has_pin
                FROM {parent} WHERE id = ?
            """, (record_id,)).fetchone()
            if row is None:
                raise ValueError("Access record not found")
            plan = dict(row)
            plan["kind"] = kind
            plan["doors"] = _access_doors(connection, kind, record_id)
            return plan
    finally:
        connection.close()


def begin_lock_operation(kind, record_id, door_id, operation):
    """Persist a single-door operation before any external command.

    The caller must independently enforce schedules, lock availability,
    PIN collision checks and ownership checks before contacting a lock.
    This function does not activate the parent access record.
    """
    parent, table, fk = _access_tables(kind)
    if operation not in ("program", "remove"):
        raise ValueError("Invalid lock operation")

    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            record = connection.execute(f"""
                SELECT status, pin, pin_lookup
                FROM {parent} WHERE id = ?
            """, (record_id,)).fetchone()
            if record is None:
                raise ValueError("Access record not found")

            doors = _access_doors(connection, kind, record_id)
            door = next((d for d in doors if d["door_id"] == door_id), None)
            if door is None or not door["entity_id"]:
                raise ValueError("Assigned lock is not configured")

            if operation == "program":
                allowed_parent_states = (
                    ("Preparing",) if kind == "guest" else ("Pending", "Active")
                )
                if record["status"] not in allowed_parent_states:
                    raise ValueError("Access record cannot be programmed")

                if not doors or any(
                    not d["entity_id"] or d["enabled"] != 1
                    for d in doors
                ):
                    raise ValueError("All assigned locks must be enabled")

                if kind == "guest":
                    rooms = [
                        row[0] for row in connection.execute("""
                            SELECT room_id FROM reservation_rooms
                            WHERE reservation_id = ?
                        """, (record_id,))
                    ]
                    required = set(get_required_doors(connection, rooms))
                    if required != {d["door_id"] for d in doors}:
                        raise ValueError("Reservation door assignments need review")

                if any(
                    d["programming_status"] not in (
                        "Pending", "Removed", "Programmed"
                    )
                    for d in doors
                ):
                    raise ValueError("Resolve outstanding lock operations first")

                if door["programming_status"] not in ("Pending", "Removed"):
                    raise ValueError("Lock is already programmed or unresolved")

                if (
                    door["programming_status"] == "Pending"
                    and door["schlage_code_id"] is not None
                ):
                    raise ValueError("Lock ownership needs verification")

                if not record["pin"]:
                    raise ValueError("Access PIN has not been prepared")
                pin = decrypt_pin(record["pin"])
                if get_pin_lookup(pin) != record["pin_lookup"]:
                    raise RuntimeError("Stored PIN verification failed")

                state = "Programming"
                saved_id = None
            else:
                if kind == "guest" and record["status"] != "Removing":
                    raise ValueError("Guest access removal has not been started")
                if door["programming_status"] not in (
                    "Programmed", "Uncertain"
                ):
                    raise ValueError("No confirmed lock code to remove")
                saved_id = door["schlage_code_id"]
                if not saved_id:
                    raise ValueError("Lock code ownership must be verified first")
                # Removal is permitted even if the lock has been disabled.
                state = "Removing"

            operation_id = secrets.token_hex(16)
            connection.execute(f"""
                UPDATE {table}
                SET programming_status = ?,
                    schlage_code_id = ?,
                    operation_id = ?,
                    last_attempt_at = CURRENT_TIMESTAMP,
                    attempt_count = attempt_count + 1,
                    last_error = NULL,
                    pin_verified = CASE WHEN ? = 'Programming'
                        THEN 0 ELSE pin_verified END,
                    removed_at = CASE WHEN ? = 'Programming'
                        THEN NULL ELSE removed_at END
                WHERE {fk} = ? AND door_id = ?
            """, (
                state, saved_id, operation_id, state, state,
                record_id, door_id
            ))

            # No secret PIN is returned in the operation metadata.
            return {
                "kind": kind, "record_id": record_id, "door_id": door_id,
                "entity_id": door["entity_id"], "operation_id": operation_id,
                "schlage_code_id": saved_id, "programming_status": state
            }
    finally:
        connection.close()


def get_operation_pin(kind, record_id, door_id, operation_id):
    """Internal use only: decrypt a PIN for a claimed programming operation."""
    parent, table, fk = _access_tables(kind)
    connection = get_connection()
    try:
        row = connection.execute(f"""
            SELECT p.pin, p.pin_lookup
            FROM {parent} AS p
            JOIN {table} AS a ON a.{fk} = p.id
            WHERE p.id = ? AND a.door_id = ?
                AND a.operation_id = ?
                AND a.programming_status = 'Programming'
        """, (record_id, door_id, operation_id)).fetchone()
        if row is None or not row["pin"]:
            raise ValueError("Programming operation PIN is unavailable")
        pin = decrypt_pin(row["pin"])
        if get_pin_lookup(pin) != row["pin_lookup"]:
            raise RuntimeError("Stored PIN verification failed")
        return pin
    finally:
        connection.close()


def finish_lock_operation(
    kind, record_id, door_id, operation_id, outcome,
    schlage_code_id=None, pin_verified=False
):
    """Persist an independently verified result or an uncertain outcome.

    'Programmed' requires the matching PIN and a verified Schlage code ID.
    'Removed' requires verification that the owned code is absent.
    Network failures, ambiguous results and collisions must be recorded
    as 'Uncertain', never as a successful operation.
    """
    _, table, fk = _access_tables(kind)
    if outcome not in ("Programmed", "Removed", "Uncertain"):
        raise ValueError("Invalid lock operation outcome")
    if outcome == "Programmed" and (
        pin_verified is not True
        or not isinstance(schlage_code_id, str)
        or not schlage_code_id.strip()
    ):
        raise ValueError("A verified PIN and Schlage code ID are required")

    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(f"""
                SELECT programming_status, schlage_code_id
                FROM {table}
                WHERE {fk} = ? AND door_id = ? AND operation_id = ?
            """, (record_id, door_id, operation_id)).fetchone()

            if not row or row["programming_status"] not in (
                "Programming", "Removing"
            ):
                raise ValueError("Operation is no longer current")

            if outcome == "Programmed":
                if row["programming_status"] != "Programming":
                    raise ValueError("Operation result does not match request")
                code_id = schlage_code_id
            elif outcome == "Removed":
                if row["programming_status"] != "Removing":
                    raise ValueError("Operation result does not match request")
                code_id = row["schlage_code_id"]
            else:
                # Never adopt an unverified lock code ID.
                code_id = row["schlage_code_id"]

            connection.execute(f"""
                UPDATE {table}
                SET programming_status = ?,
                    schlage_code_id = ?,
                    pin_verified = CASE WHEN ? = 'Programmed'
                        THEN 1 ELSE 0 END,
                    programmed_at = CASE WHEN ? = 'Programmed'
                        THEN CURRENT_TIMESTAMP ELSE programmed_at END,
                    removed_at = CASE WHEN ? = 'Removed'
                        THEN CURRENT_TIMESTAMP ELSE removed_at END,
                    last_error = CASE WHEN ? = 'Uncertain'
                        THEN 'Lock result uncertain; verification required'
                        ELSE NULL END,
                    operation_id = NULL
                WHERE {fk} = ? AND door_id = ? AND operation_id = ?
            """, (
                outcome, code_id, outcome, outcome, outcome, outcome,
                record_id, door_id, operation_id
            ))
            return True
    finally:
        connection.close()


# Guest access lifecycle. No network commands or calendar triggers are
# performed here. The access service must enforce the reservation window,
# confirm lock availability, verify readback and handle physical recovery.


def _guest_record(connection, reservation_id):
    if type(reservation_id) is not int or reservation_id < 1:
        raise ValueError("Invalid reservation ID")
    row = connection.execute("""
        SELECT id, status, pin, pin_lookup, checkin, checkout
        FROM reservations WHERE id = ?
    """, (reservation_id,)).fetchone()
    if row is None:
        raise ValueError("Reservation not found")
    return row


def _guest_required_doors(connection, reservation_id):
    rooms = connection.execute("""
        SELECT r.room_id, r.enabled, s.enabled AS suite_enabled
        FROM reservation_rooms AS rr
        JOIN rooms AS r ON r.room_id = rr.room_id
        JOIN suites AS s ON s.suite_id = r.suite_id
        WHERE rr.reservation_id = ?
    """, (reservation_id,)).fetchall()

    if not rooms or any(
        row["enabled"] != 1 or row["suite_enabled"] != 1 for row in rooms
    ):
        raise ValueError("Reservation room assignments need review")

    required = set(get_required_doors(
        connection, [row["room_id"] for row in rooms]
    ))
    doors = _access_doors(connection, "guest", reservation_id)

    if required != {door["door_id"] for door in doors}:
        raise ValueError("Reservation door assignments need review")
    if not doors or any(
        not door["entity_id"] or door["enabled"] != 1 for door in doors
    ):
        raise ValueError("All assigned locks must be configured and enabled")
    return doors


def _guest_event(connection, reservation_id, event_type):
    # Keep event messages generic; never store a plaintext PIN.
    connection.execute("""
        INSERT INTO access_events (reservation_id, event_type)
        VALUES (?, ?)
    """, (reservation_id, event_type))


def prepare_guest_access(reservation_id):
    """Allocate one encrypted PIN for a saved reservation before any write.

    This function deliberately does not choose a lead time. The calling
    access service uses the saved check-in/checkout as the native window.
    """
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] != "Pending" or row["pin"] is not None:
                raise ValueError("Reservation is not ready for preparation")

            doors = _guest_required_doors(connection, reservation_id)
            if any(
                door["programming_status"] != "Pending"
                or door["schlage_code_id"] is not None
                for door in doors
            ):
                raise ValueError("Resolve previous lock operations first")

            door_ids = [door["door_id"] for door in doors]
            marks = ",".join("?" for _ in door_ids)
            # Shared suite entrances may have many valid scheduled guest
            # codes; only unresolved operations block new preparation.
            unresolved = connection.execute(f"""
                SELECT 1 FROM reservation_doors
                WHERE door_id IN ({marks})
                AND reservation_id != ?
                AND (
                    programming_status NOT IN ('Pending', 'Programmed', 'Removed')
                    OR (
                        programming_status = 'Pending'
                        AND schlage_code_id IS NOT NULL
                    )
                    OR (
                        programming_status = 'Programmed'
                        AND (schlage_code_id IS NULL OR pin_verified != 1)
                    )
                )
                UNION ALL
                SELECT 1 FROM management_code_doors
                WHERE door_id IN ({marks})
                AND (
                    programming_status NOT IN ('Pending', 'Programmed', 'Removed')
                    OR (
                        programming_status = 'Pending'
                        AND schlage_code_id IS NOT NULL
                    )
                    OR (
                        programming_status = 'Programmed'
                        AND (schlage_code_id IS NULL OR pin_verified != 1)
                    )
                )
                LIMIT 1
            """, (*door_ids, reservation_id, *door_ids)).fetchone()

            if unresolved:
                raise ValueError("An assigned lock has unresolved access")

            pin = generate_unique_guest_pin(connection)
            connection.execute("""
                UPDATE reservations
                SET pin = ?, pin_lookup = ?, status = 'Preparing'
                WHERE id = ?
            """, (encrypt_pin(pin), get_pin_lookup(pin), reservation_id))

            _guest_event(connection, reservation_id, "guest_access_preparing")
            return {"reservation_id": reservation_id, "door_count": len(doors)}
    finally:
        connection.close()


def get_guest_access_pin(reservation_id, *, for_display=False):
    """Return the decrypted PIN internally, or for an approved reveal.

    Display requires all assigned locks to have passed verification.
    The caller must additionally enforce authentication and expiry rules.
    """
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN")
            row = _guest_record(connection, reservation_id)
            if row["status"] not in (
                "Preparing", "Scheduled", "Review", "Removing"
            ) or not row["pin"]:
                raise ValueError("Guest PIN is not available")
            if for_display:
                if row["status"] != "Scheduled":
                    raise ValueError("Guest PIN is not ready to issue")
                doors = _guest_required_doors(connection, reservation_id)
                if not all(
                    door["programming_status"] == "Programmed"
                    and door["pin_verified"] == 1
                    and bool(door["schlage_code_id"])
                    for door in doors
                ):
                    raise ValueError("All guest locks must be verified")
            pin = decrypt_pin(row["pin"])
            if get_pin_lookup(pin) != row["pin_lookup"]:
                raise RuntimeError("Stored PIN verification failed")
            return pin
    finally:
        connection.close()


def finish_guest_access_programming(reservation_id):
    """Mark a reservation Scheduled only when every door is verified."""
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] != "Preparing" or not row["pin"]:
                raise ValueError("Reservation is not being prepared")
            doors = _guest_required_doors(connection, reservation_id)
            if not all(
                door["programming_status"] == "Programmed"
                and door["pin_verified"] == 1
                and bool(door["schlage_code_id"])
                for door in doors
            ):
                raise ValueError("Not all assigned locks have verified access")
            pin = decrypt_pin(row["pin"])
            if get_pin_lookup(pin) != row["pin_lookup"]:
                raise RuntimeError("Stored PIN verification failed")
            connection.execute("""
                UPDATE reservations SET status = 'Scheduled' WHERE id = ?
            """, (reservation_id,))
            _guest_event(connection, reservation_id, "guest_access_scheduled")
            return True
    finally:
        connection.close()


def abort_guest_unwritten_operation(reservation_id, door_id, operation_id):
    """Release a claim ONLY after a proven pre-command rejection.

    The caller must know no physical programming command was sent.
    Do not use this for existing managed code names or uncertain results.
    """
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] != "Preparing":
                raise ValueError("Guest preparation is not current")
            cursor = connection.execute("""
                UPDATE reservation_doors
                SET programming_status = 'Pending',
                    operation_id = NULL,
                    pin_verified = 0,
                    last_error = 'Preflight rejected; no command sent'
                WHERE reservation_id = ? AND door_id = ?
                AND operation_id = ?
                AND programming_status = 'Programming'
                AND schlage_code_id IS NULL
            """, (reservation_id, door_id, operation_id))
            if cursor.rowcount != 1:
                raise ValueError("Programming claim is no longer current")
            return True
    finally:
        connection.close()


def release_unwritten_guest_preparation(reservation_id):
    """Return to Pending only if no claimed door was written or unresolved."""
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] != "Preparing":
                raise ValueError("Guest preparation is not current")
            doors = connection.execute("""
                SELECT programming_status, schlage_code_id, operation_id
                FROM reservation_doors WHERE reservation_id = ?
            """, (reservation_id,)).fetchall()
            if not doors or any(
                door["programming_status"] != "Pending"
                or door["schlage_code_id"] is not None
                or door["operation_id"] is not None
                for door in doors
            ):
                raise ValueError("Access must be verified and removed first")
            connection.execute("""
                UPDATE reservations
                SET status = 'Pending', pin = NULL, pin_lookup = NULL
                WHERE id = ?
            """, (reservation_id,))
            _guest_event(connection, reservation_id, "guest_access_preflight_rejected")
            return True
    finally:
        connection.close()


def mark_guest_access_review(reservation_id):
    """Block PIN issuance after a partial, uncertain or interrupted operation."""
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] not in ("Preparing", "Scheduled", "Review", "Removing"):
                raise ValueError("Reservation is not in an access operation")
            connection.execute("""
                UPDATE reservations SET status = 'Review' WHERE id = ?
            """, (reservation_id,))
            _guest_event(connection, reservation_id, "guest_access_review_required")
            return True
    finally:
        connection.close()


def begin_guest_access_removal(reservation_id):
    """Freeze guest PIN issuance before a removal or rollback pass."""
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] not in ("Preparing", "Scheduled", "Review", "Removing"):
                raise ValueError("No prepared guest access to remove")
            if not row["pin"]:
                raise ValueError("Stored guest PIN is missing; manual review required")
            inflight = connection.execute("""
                SELECT 1 FROM reservation_doors
                WHERE reservation_id = ? AND operation_id IS NOT NULL
                LIMIT 1
            """, (reservation_id,)).fetchone()
            if inflight:
                raise ValueError("A lock operation is still in progress")

            connection.execute("""
                UPDATE reservations SET status = 'Removing' WHERE id = ?
            """, (reservation_id,))
            _guest_event(connection, reservation_id, "guest_access_removing")
            return True
    finally:
        connection.close()


def reconcile_guest_door_absent(reservation_id, door_id):
    """Record absence ONLY after the service verifies name, ID and PIN.

    This operation never adopts an unknown code or sends a lock command.
    """
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] != "Removing":
                raise ValueError("Guest removal is not current")
            cursor = connection.execute("""
                UPDATE reservation_doors
                SET programming_status = 'Removed',
                    pin_verified = 0,
                    removed_at = CURRENT_TIMESTAMP,
                    last_error = NULL
                WHERE reservation_id = ? AND door_id = ?
                    AND operation_id IS NULL
                    AND programming_status IN (
                        'Pending', 'Programmed', 'Removed', 'Uncertain'
                    )
            """, (reservation_id, door_id))
            if cursor.rowcount != 1:
                raise ValueError("Door cannot be reconciled")
            return True
    finally:
        connection.close()


def finish_guest_access_removal(reservation_id, disposition):
    """Finalize only after every assigned lock is verified free of the PIN.

    'Pending' allows editing and a future programming attempt.
    'Cancelled' and 'Completed' close the reservation.
    """
    if disposition not in ("Pending", "Cancelled", "Completed"):
        raise ValueError("Invalid removal disposition")
    connection = get_connection()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            row = _guest_record(connection, reservation_id)
            if row["status"] != "Removing":
                raise ValueError("Guest removal is not current")
            doors = connection.execute("""
                SELECT programming_status, operation_id
                FROM reservation_doors WHERE reservation_id = ?
            """, (reservation_id,)).fetchall()
            if not doors or any(
                door["programming_status"] != "Removed"
                or door["operation_id"] is not None
                for door in doors
            ):
                raise ValueError("Every assigned lock must be verified clear")

            connection.execute("""
                UPDATE reservations
                SET status = ?, pin = NULL, pin_lookup = NULL
                WHERE id = ?
            """, (disposition, reservation_id))

            if disposition == "Pending":
                # Permit editing or a newly confirmed program operation.
                # The last attempt timestamps and access events remain.
                connection.execute("""
                    UPDATE reservation_doors
                    SET programming_status = 'Pending',
                        schlage_code_id = NULL,
                        pin_verified = 0,
                        operation_id = NULL,
                        last_error = NULL
                    WHERE reservation_id = ?
                """, (reservation_id,))

            _guest_event(
                connection, reservation_id,
                {"Pending": "guest_access_cleared",
                 "Cancelled": "guest_access_cancelled",
                 "Completed": "guest_access_completed"}[disposition]
            )
            return True
    finally:
        connection.close()
