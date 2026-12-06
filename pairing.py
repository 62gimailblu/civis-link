"""Single-use device pairing for an authenticated Civis account."""

from contextlib import closing
import hashlib
import json
import re
import secrets
import sqlite3
import time
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def pairing_message(code, device_name):
    """Canonical message signed by the Windows client during enrollment."""
    data = {"code": code, "name": device_name.strip(), "purpose": "civis-device-pairing-v1"}
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class InvalidPairingCode(ValueError):
    """The code is invalid, expired or already used."""


class PairingStore:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as database, database:
            database.executescript("""
                CREATE TABLE IF NOT EXISTS pairing_codes (
                    digest TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    public_key_fingerprint TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS mesh_invites (
                    digest TEXT PRIMARY KEY REFERENCES pairing_codes (digest) ON DELETE CASCADE,
                    url TEXT NOT NULL
                );
            """)

    def issue(self, authenticated_account_id, mesh_invite=None):
        """Create a ten-minute code after the caller authenticates the account."""
        if not authenticated_account_id:
            raise ValueError("An authenticated account is required")
        code = secrets.token_urlsafe(24)
        now = int(time.time())
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("PRAGMA foreign_keys = ON")
            database.execute("DELETE FROM pairing_codes WHERE expires_at <= ?", (now,))
            database.execute(
                "INSERT INTO pairing_codes VALUES (?, ?, ?)",
                (self._digest(code), authenticated_account_id, now + 600),
            )
            if mesh_invite is not None:
                database.execute("INSERT INTO mesh_invites VALUES (?, ?)", (self._digest(code), mesh_invite))
        return code

    def redeem(self, code, device_name, public_key, signature):
        """Verify possession of the key and bind the PC to the code's owner."""
        device_id, _ = self.redeem_with_invite(code, device_name, public_key, signature)
        return device_id

    def redeem_with_invite(self, code, device_name, public_key, signature):
        if not re.fullmatch(r"[A-Za-z0-9_-]{32}", code):
            raise InvalidPairingCode()
        name = device_name.strip()
        if not 1 <= len(name) <= 100:
            raise ValueError("Device name must be between 1 and 100 characters")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, pairing_message(code, name))
        except (ValueError, InvalidSignature) as error:
            raise InvalidPairingCode() from error
        fingerprint = hashlib.sha256(public_key).hexdigest()
        digest = self._digest(code)
        device_id = str(uuid.uuid4())
        with closing(sqlite3.connect(self.path)) as database, database:
            database.execute("PRAGMA foreign_keys = ON")
            database.execute("BEGIN IMMEDIATE")
            row = database.execute(
                """SELECT account_id, url FROM pairing_codes
                   LEFT JOIN mesh_invites USING (digest)
                   WHERE digest = ? AND expires_at > ?""",
                (digest, int(time.time())),
            ).fetchone()
            if row is None:
                raise InvalidPairingCode()
            database.execute(
                "INSERT INTO devices VALUES (?, ?, ?, ?)",
                (device_id, row[0], name, fingerprint),
            )
            database.execute("DELETE FROM pairing_codes WHERE digest = ?", (digest,))
        return device_id, row[1]

    def list_devices(self, authenticated_account_id):
        if not authenticated_account_id:
            raise ValueError("An authenticated account is required")
        with closing(sqlite3.connect(self.path)) as database:
            return database.execute(
                "SELECT id, name FROM devices WHERE account_id = ? ORDER BY name, id",
                (authenticated_account_id,),
            ).fetchall()

    def revoke_device(self, authenticated_account_id, device_id):
        """Remove the association only if it belongs to the authenticated user."""
        if not authenticated_account_id:
            raise ValueError("An authenticated account is required")
        with closing(sqlite3.connect(self.path)) as database, database:
            removed = database.execute(
                "DELETE FROM devices WHERE account_id = ? AND id = ?",
                (authenticated_account_id, device_id),
            )
            return removed.rowcount == 1

    @staticmethod
    def _digest(code):
        return hashlib.sha256(code.encode("ascii")).hexdigest()
