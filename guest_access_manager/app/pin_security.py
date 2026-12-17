import os
import re
import hmac
import hashlib
import secrets

from pathlib import Path
from functools import lru_cache
from cryptography.fernet import Fernet


DATA_DIRECTORY = Path("/data")

ENCRYPTION_KEY_PATH = DATA_DIRECTORY / "pin.key"
LOOKUP_KEY_PATH = DATA_DIRECTORY / "pin_lookup.key"


def load_or_create_key(path, generator):
    DATA_DIRECTORY.mkdir(parents=True, exist_ok=True)

    try:
        with path.open("rb") as key_file:
            key = key_file.read()

    except FileNotFoundError:
        key = generator()

        try:
            descriptor = os.open(
                str(path),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600
            )

        except FileExistsError:
            with path.open("rb") as key_file:
                key = key_file.read()

        else:
            with os.fdopen(descriptor, "wb") as key_file:
                key_file.write(key)
                key_file.flush()
                os.fsync(key_file.fileno())

    os.chmod(path, 0o600)

    if not key:
        raise RuntimeError("PIN security key is empty")

    return key


@lru_cache(maxsize=1)
def get_encryption():
    key = load_or_create_key(
        ENCRYPTION_KEY_PATH,
        Fernet.generate_key
    )

    return Fernet(key)


@lru_cache(maxsize=1)
def get_lookup_key():
    key = load_or_create_key(
        LOOKUP_KEY_PATH,
        lambda: secrets.token_bytes(32)
    )

    if len(key) != 32:
        raise RuntimeError("Invalid PIN lookup key")

    return key


def initialize_pin_security():
    get_encryption()
    get_lookup_key()


def validate_pin(pin):
    if not isinstance(pin, str):
        raise ValueError("PIN must be a string")

    if not re.fullmatch(r"[0-9]{4}", pin):
        raise ValueError(
            "PIN must contain exactly four digits"
        )

    return pin


def encrypt_pin(pin):
    if not isinstance(pin, str):
        raise ValueError("Invalid PIN")

    if not re.fullmatch(r"[0-9]{4,8}", pin):
        raise ValueError("Invalid PIN format")

    encrypted = get_encryption().encrypt(
        pin.encode("utf-8")
    )

    return encrypted.decode("ascii")


def decrypt_pin(encrypted_pin):
    if not encrypted_pin:
        return None

    decrypted = get_encryption().decrypt(
        encrypted_pin.encode("ascii")
    )

    return decrypted.decode("utf-8")


def get_pin_lookup(pin):
    if not isinstance(pin, str):
        raise ValueError("Invalid PIN")

    return hmac.new(
        get_lookup_key(),
        pin.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def generate_pin():
    return f"{secrets.randbelow(10000):04d}"
