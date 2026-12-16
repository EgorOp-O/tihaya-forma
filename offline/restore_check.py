"""Check a decrypted snapshot in memory without writing the SQLite file to disk."""
import sqlite3
import sys

db = sqlite3.connect(":memory:")
try:
    db.deserialize(sys.stdin.buffer.read())
    db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    db.execute("PRAGMA trusted_schema = OFF")
    db.execute("PRAGMA temp_store = MEMORY")
    db.execute("PRAGMA query_only = ON")
    if (db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or db.execute("PRAGMA foreign_key_check").fetchone()
            or db.execute("SELECT 1 FROM sessions LIMIT 1").fetchone()
            or db.execute("SELECT count(*) FROM key_verifier WHERE id = 1").fetchone() != (1,)):
        raise ValueError("Invalid snapshot")
    db.execute("SELECT id, contact_ciphertext, integrity_tag FROM bookings LIMIT 1")
    db.execute("SELECT history_tag FROM booking_history LIMIT 1")
finally:
    db.close()
