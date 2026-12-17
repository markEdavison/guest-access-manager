
import os
import sqlite3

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
                JOIN reservations AS r
                    ON r.id = rd.reservation_id
                WHERE rd.door_id = ?
                AND (
                    rd.programming_status != 'Pending'
                    OR (
                        r.pin IS NOT NULL
                        AND r.status NOT IN ('Cancelled', 'Completed')
                    )
                )
                LIMIT 1
            """, (door_id,)).fetchone()

            if active_access:
                raise ValueError(
                    "Cannot disable a lock with programmed "
                    "or potentially active guest access"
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
        AND status NOT IN ('Cancelled', 'Completed')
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
            AND status NOT IN ('Cancelled', 'Completed')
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
