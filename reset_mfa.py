"""Reset TOTP MFA secrets for all ZTGuard accounts.

Run this from the same folder as app.py:
    python reset_mfa.py

A timestamped database backup is created before any changes.
This changes MFA secrets only; usernames, passwords, roles and permissions stay intact.
"""
import base64
import secrets
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path(os.getenv("ZTGUARD_DB_PATH", Path(__file__).resolve().parent / "ztguard.db")).expanduser().resolve()

if not DB_PATH.exists():
    raise SystemExit(f"Database not found: {DB_PATH}")

backup_path = DB_PATH.with_name(
    f"ztguard_backup_before_mfa_reset_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
)
shutil.copy2(DB_PATH, backup_path)
print(f"Database backup created: {backup_path.name}")

con = sqlite3.connect(DB_PATH)
try:
    rows = con.execute("SELECT username FROM users ORDER BY username").fetchall()
    if not rows:
        raise SystemExit("No user accounts found in the database.")

    updated = []
    for (username,) in rows:
        # 20 random bytes = 160 bits; valid for current PyOTP versions.
        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        con.execute(
            "UPDATE users SET totp_secret=? WHERE username=?",
            (secret, username),
        )
        updated.append((username, secret))

    con.commit()
except Exception:
    con.rollback()
    raise
finally:
    con.close()

print("\nNEW MFA SETUP KEYS")
print("Register each key in an authenticator app as a Time-based account.")
print("Use the key matching the username. These keys are shown only this time.\n")
for username, secret in updated:
    print(f"{username}: {secret}")

print("\nMFA reset complete. Passwords, roles and permissions were not changed.")
print("Keep these keys private. Do not run this script again unless you intend to reset MFA again.")
input("\nPress Enter to close...")
