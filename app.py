import os
import sqlite3
import secrets
import hashlib
import hmac
import base64
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import pyotp
import streamlit as st
from cryptography.fernet import Fernet, InvalidToken

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("ZTGUARD_DB_PATH", APP_DIR / "ztguard.db"))
ROLES = ["Admin", "Manager", "Employee"]
RESOURCES = ["Public Documents", "Employee Records", "Financial Reports", "System Settings"]
DEFAULT_PERMISSIONS = {
    "Admin": RESOURCES,
    "Manager": ["Public Documents", "Employee Records", "Financial Reports"],
    "Employee": ["Public Documents"],
}
PBKDF2_ITERATIONS = 310_000

st.set_page_config(page_title="ZTGuard | Zero Trust Security", page_icon="🛡️", layout="wide")


def now():
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def db():
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return salt.hex(), digest.hex()


def verify_password(password, salt_hex, hash_hex):
    _, candidate = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(candidate, hash_hex)


def get_fernet():
    key = os.getenv("ZTGUARD_FERNET_KEY")
    if key:
        try:
            return Fernet(key.encode())
        except Exception:
            st.error("ZTGUARD_FERNET_KEY is invalid. Generate one with Fernet.generate_key().")
            st.stop()
    # Demonstration fallback only. Set a private key in .env for deployments.
    fallback = base64.urlsafe_b64encode(hashlib.sha256(b"ZTGuard-DEMO-ONLY-CHANGE-ME").digest())
    return Fernet(fallback)


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            permissions TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'INFO',
            archived INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS access_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            username TEXT NOT NULL,
            resource TEXT NOT NULL,
            device TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT NOT NULL
        );
        """)
        # Safe additive migration for databases created by earlier ZTGuard builds.
        cols = {r["name"] for r in con.execute("PRAGMA table_info(users)")}
        for name, definition in [
            ("full_name", "TEXT NOT NULL DEFAULT ''"),
            ("active", "INTEGER NOT NULL DEFAULT 1"),
            ("permissions", "TEXT NOT NULL DEFAULT ''"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if name not in cols:
                con.execute(f"ALTER TABLE users ADD COLUMN {name} {definition}")
        # Keep any existing accounts. Seed only when the username is absent.
        demos = [
            ("admin", "ZTGuard Administrator", "Admin", "Admin@123", "JXSASWZJVYYPEMWVY7COGY7SVNCOXHXD"),
            ("manager", "Demo Manager", "Manager", "Manager@123", "SGMMI7TZVAE536O6BSL5DKGWHUSBZ54N"),
            ("employee", "Demo Employee", "Employee", "Employee@123", "M4D27PBD27SXQDPWQMMCVOGIMHUS6CLX"),
        ]
        for username, full_name, role, password, secret in demos:
            if not con.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                salt, hashed = hash_password(password)
                con.execute(
                    """INSERT INTO users(username,full_name,role,password_salt,password_hash,
                       totp_secret,active,permissions,created_at) VALUES(?,?,?,?,?,?,1,?,?)""",
                    (username, full_name, role, salt, hashed, secret,
                     ",".join(DEFAULT_PERMISSIONS[role]), now())
                )


def write_log(actor, action, details, severity="INFO"):
    with db() as con:
        con.execute(
            "INSERT INTO logs(timestamp,actor,action,details,severity) VALUES(?,?,?,?,?)",
            (now(), actor, action, details, severity)
        )


def get_user(username):
    with db() as con:
        return con.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()


def user_permissions(user):
    if user["role"] == "Admin":
        return RESOURCES
    raw = user["permissions"] or ""
    return [x for x in raw.split(",") if x in RESOURCES]


def active_admin_count():
    with db() as con:
        return con.execute("SELECT COUNT(*) FROM users WHERE role='Admin' AND active=1").fetchone()[0]


def require_admin():
    if not st.session_state.get("user") or st.session_state.user["role"] != "Admin":
        st.error("Access denied. This area is available to Admin accounts only.")
        st.stop()


def login_screen():
    st.title("🛡️ ZTGuard")
    st.subheader("Zero Trust Security Management System")
    st.caption("Never trust, always verify — educational enterprise security simulation")
    with st.container(border=True):
        st.markdown("### Sign in")
        username = st.text_input("Username", key="login_username")
        password = st.text_input("Password", type="password", key="login_password")
        otp = st.text_input("6-digit authenticator code", max_chars=6, key="login_otp")
        device = st.selectbox("Device status", ["Trusted device", "Untrusted device"])
        if st.button("Verify and sign in", type="primary", use_container_width=True):
            user = get_user(username.strip())
            if not user or not user["active"] or not verify_password(password, user["password_salt"], user["password_hash"]):
                write_log(username.strip() or "Unknown", "LOGIN_FAILED", "Invalid credentials or inactive account", "WARNING")
                st.error("Invalid credentials or inactive account.")
                return
            try:
                totp = pyotp.TOTP(user["totp_secret"])
                secret_is_usable = len(base64.b32decode(user["totp_secret"].upper() + "=" * ((8 - len(user["totp_secret"]) % 8) % 8))) >= 14
            except Exception:
                secret_is_usable = False
                totp = None
            if not secret_is_usable:
                st.error("This account has an outdated or invalid MFA secret. Close the app and run: python reset_mfa.py")
                return
            if not otp.isdigit() or len(otp) != 6 or not totp.verify(otp, valid_window=1):
                write_log(user["username"], "MFA_FAILED", "Invalid or expired one-time password", "WARNING")
                st.error("Invalid or expired OTP. Check your authenticator app and computer time.")
                return
            st.session_state.user = dict(user)
            st.session_state.device = device
            write_log(user["username"], "LOGIN_SUCCESS", f"MFA verified; device marked {device}")
            st.rerun()
    with st.expander("Demo account credentials"):
        st.warning("These are classroom demo accounts only. Change the passwords before sharing or deploying.")
        st.table(pd.DataFrame([
            ["admin", "Admin@123", "Admin"],
            ["manager", "Manager@123", "Manager"],
            ["employee", "Employee@123", "Employee"],
        ], columns=["Username", "Demo password", "Role"]))
        st.caption("Authenticator setup keys are intentionally not displayed on this public login screen. See DEMO_MFA_SETUP.txt for the fresh-install demo keys. Existing installations should use reset_mfa.py and register the newly printed keys.")


def dashboard():
    user = st.session_state.user
    st.sidebar.title("🛡️ ZTGuard")
    st.sidebar.write(f"**{user['full_name']}**")
    st.sidebar.caption(f"{user['username']} · {user['role']}")
    st.sidebar.caption(f"Device: {st.session_state.device}")
    pages = ["Overview", "Resource Access", "My Account"]
    if user["role"] == "Admin":
        pages += ["User Management", "Security Logs", "Threat Simulation", "Encryption Demo"]
    page = st.sidebar.radio("Navigation", pages)
    if st.sidebar.button("Sign out", use_container_width=True):
        write_log(user["username"], "LOGOUT", "User signed out")
        for key in ["user", "device"]:
            st.session_state.pop(key, None)
        st.rerun()

    if page == "Overview":
        overview(user)
    elif page == "Resource Access":
        resource_access(user)
    elif page == "My Account":
        my_account(user)
    elif page == "User Management":
        require_admin()
        user_management(user)
    elif page == "Security Logs":
        require_admin()
        security_logs(user)
    elif page == "Threat Simulation":
        require_admin()
        threat_simulation(user)
    elif page == "Encryption Demo":
        require_admin()
        encryption_demo(user)


def overview(user):
    st.title("Zero Trust Security Overview")
    st.write("ZTGuard evaluates every resource request using identity, role permissions, MFA-authenticated session, and simulated device trust.")
    c1, c2, c3 = st.columns(3)
    with db() as con:
        users = con.execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0]
        requests = con.execute("SELECT COUNT(*) FROM access_events").fetchone()[0]
        denied = con.execute("SELECT COUNT(*) FROM access_events WHERE decision='DENIED'").fetchone()[0]
    c1.metric("Active users", users)
    c2.metric("Access requests", requests)
    c3.metric("Denied requests", denied)
    st.markdown("### Zero Trust checks")
    st.markdown("- **Verify identity:** password and time-based OTP are required at sign-in.\n- **Least privilege:** resource permissions are checked for each request.\n- **Device context:** untrusted devices are denied protected resources in this simulation.\n- **Continuous evidence:** access decisions are recorded for Admin review.")
    st.info("This is a local educational simulation. Device trust is selected by the user and is not verified by an endpoint agent.")


def resource_access(user):
    st.title("Resource Access Portal")
    st.caption("Each request is evaluated independently; a successful login does not grant universal access.")
    resource = st.selectbox("Select enterprise resource", RESOURCES)
    if st.button("Request access", type="primary"):
        permissions = user_permissions(user)
        if st.session_state.device != "Trusted device":
            decision, reason = "DENIED", "Device is marked untrusted"
        elif resource not in permissions:
            decision, reason = "DENIED", f"Role {user['role']} does not have permission for {resource}"
        else:
            decision, reason = "GRANTED", "Identity, MFA session, device and resource permission checks passed"
        with db() as con:
            con.execute("INSERT INTO access_events(timestamp,username,resource,device,decision,reason) VALUES(?,?,?,?,?,?)",
                        (now(), user["username"], resource, st.session_state.device, decision, reason))
        write_log(user["username"], f"ACCESS_{decision}", f"{resource}: {reason}", "WARNING" if decision == "DENIED" else "INFO")
        if decision == "GRANTED":
            st.success(f"Access granted to {resource}.")
            st.markdown("#### Simulated resource preview")
            st.write(f"Protected area: **{resource}**")
            st.caption("This preview represents a segmented enterprise resource; no real company data is connected.")
        else:
            st.error(f"Access denied: {reason}")
    with db() as con:
        events = con.execute("SELECT timestamp,resource,device,decision,reason FROM access_events WHERE username=? ORDER BY id DESC LIMIT 10",
                             (user["username"],)).fetchall()
    st.markdown("### Recent access decisions")
    st.dataframe(pd.DataFrame([dict(x) for x in events]), use_container_width=True, hide_index=True)


def my_account(user):
    st.title("My Account")
    st.write(f"**Name:** {user['full_name']}")
    st.write(f"**Username:** {user['username']}")
    st.write(f"**Role:** {user['role']}")
    st.write("**Permissions:** " + ", ".join(user_permissions(user)))
    st.markdown("### Change your password")
    with st.form("change_password_form"):
        current = st.text_input("Current password", type="password")
        new = st.text_input("New password", type="password")
        confirm = st.text_input("Confirm new password", type="password")
        submitted = st.form_submit_button("Update password")
    if submitted:
        fresh = get_user(user["username"])
        if not verify_password(current, fresh["password_salt"], fresh["password_hash"]):
            st.error("Current password is incorrect.")
        elif len(new) < 10 or not any(c.isupper() for c in new) or not any(c.isdigit() for c in new):
            st.error("Use at least 10 characters, including an uppercase letter and a number.")
        elif new != confirm:
            st.error("New passwords do not match.")
        else:
            salt, hashed = hash_password(new)
            with db() as con:
                con.execute("UPDATE users SET password_salt=?,password_hash=? WHERE id=?", (salt, hashed, user["id"]))
            write_log(user["username"], "PASSWORD_CHANGED", "User changed own password")
            st.success("Password updated. Please sign out and sign in again.")


def user_management(admin):
    st.title("User & Access Management")
    with db() as con:
        rows = con.execute("SELECT id,username,full_name,role,active,permissions,created_at FROM users ORDER BY id").fetchall()
    df = pd.DataFrame([dict(r) for r in rows])
    st.dataframe(df, use_container_width=True, hide_index=True)
    tab1, tab2, tab3 = st.tabs(["Add user", "Edit account", "Customize permissions"])

    with tab1:
        st.markdown("#### Create an account")
        with st.form("create_user"):
            username = st.text_input("Username (letters, numbers, . _ -)")
            full_name = st.text_input("Full name")
            role = st.selectbox("Role", ["Employee", "Manager", "Admin"])
            password = st.text_input("Temporary password", type="password")
            create = st.form_submit_button("Create account")
        if create:
            if not username.strip() or not full_name.strip() or not username.replace("_","").replace("-","").replace(".","").isalnum():
                st.error("Enter a valid username and full name.")
            elif len(password) < 10 or not any(c.isupper() for c in password) or not any(c.isdigit() for c in password):
                st.error("Password must be at least 10 characters and include an uppercase letter and a number.")
            elif get_user(username.strip()):
                st.error("That username already exists.")
            else:
                secret = pyotp.random_base32()
                salt, hashed = hash_password(password)
                with db() as con:
                    con.execute("""INSERT INTO users(username,full_name,role,password_salt,password_hash,totp_secret,
                                   active,permissions,created_at) VALUES(?,?,?,?,?,?,1,?,?)""",
                                (username.strip(), full_name.strip(), role, salt, hashed, secret,
                                 ",".join(DEFAULT_PERMISSIONS[role]), now()))
                write_log(admin["username"], "USER_CREATED", f"Created {username.strip()} with role {role}")
                st.success(f"Account created for {username.strip()}.")
                st.warning("Share this TOTP setup secret securely with the new user. It is displayed here only now.")
                st.code(secret)
                st.caption("Authenticator app → Add account → Enter setup key → Time-based. User signs in with the temporary password and current 6-digit OTP.")

    with tab2:
        st.markdown("#### Update or disable an account")
        choices = [r["username"] for r in rows]
        target_name = st.selectbox("Select account", choices, key="edit_target")
        target = get_user(target_name)
        with st.form("edit_user"):
            new_name = st.text_input("Full name", value=target["full_name"])
            new_role = st.selectbox("Role", ROLES, index=ROLES.index(target["role"]))
            new_password = st.text_input("Set new password (leave blank to keep current)", type="password")
            active = st.checkbox("Account active", value=bool(target["active"]))
            save = st.form_submit_button("Save account changes")
        if save:
            if target["id"] == admin["id"] and not active:
                st.error("You cannot deactivate your own active admin account.")
            elif target["role"] == "Admin" and target["active"] and (new_role != "Admin" or not active) and active_admin_count() <= 1:
                st.error("Cannot remove or deactivate the last active Admin.")
            elif new_password and (len(new_password) < 10 or not any(c.isupper() for c in new_password) or not any(c.isdigit() for c in new_password)):
                st.error("New password must be at least 10 characters and include uppercase and number.")
            else:
                if new_password:
                    salt, hashed = hash_password(new_password)
                else:
                    salt, hashed = target["password_salt"], target["password_hash"]
                with db() as con:
                    con.execute("""UPDATE users SET full_name=?,role=?,active=?,password_salt=?,password_hash=?,
                                   permissions=? WHERE id=?""",
                                (new_name.strip(), new_role, int(active), salt, hashed,
                                 ",".join(DEFAULT_PERMISSIONS[new_role]) if new_role != target["role"] else target["permissions"],
                                 target["id"]))
                write_log(admin["username"], "USER_UPDATED", f"Updated account {target_name}; role={new_role}; active={active}")
                if new_password:
                    write_log(admin["username"], "PASSWORD_RESET", f"Admin reset password for {target_name}", "WARNING")
                st.success("Account updated.")
                st.rerun()
        if st.button("Reset MFA secret for selected account"):
            new_secret = pyotp.random_base32()
            with db() as con:
                con.execute("UPDATE users SET totp_secret=? WHERE id=?", (new_secret, target["id"]))
            write_log(admin["username"], "MFA_RESET", f"Admin reset MFA for {target_name}", "WARNING")
            st.warning("New authenticator setup secret — give it securely to the account owner:")
            st.code(new_secret)
            st.caption("The previous authenticator code will no longer work.")

    with tab3:
        st.markdown("#### Set resource-level permissions")
        choices = [r["username"] for r in rows if r["role"] != "Admin"]
        if choices:
            target_name = st.selectbox("Select non-admin account", choices, key="permission_target")
            target = get_user(target_name)
            current = user_permissions(target)
            selected = st.multiselect("Allowed resources", RESOURCES, default=current)
            if st.button("Save permissions"):
                with db() as con:
                    con.execute("UPDATE users SET permissions=? WHERE id=?", (",".join(selected), target["id"]))
                write_log(admin["username"], "PERMISSIONS_CHANGED", f"Changed permissions for {target_name}: {selected}")
                st.success("Permissions updated.")
                st.rerun()
        else:
            st.info("Create a non-admin account to customize permissions.")


def security_logs(admin):
    require_admin()
    st.title("🔐 Security Logs — Admin Only")
    st.warning("This page is intentionally hidden from Manager and Employee accounts. Access is checked again on the server side.")
    with db() as con:
        rows = con.execute("SELECT * FROM logs WHERE archived=0 ORDER BY id DESC").fetchall()
    logs = pd.DataFrame([dict(r) for r in rows])
    c1, c2 = st.columns(2)
    c1.metric("Visible active logs", len(logs))
    with db() as con:
        archived_count = con.execute("SELECT COUNT(*) FROM logs WHERE archived=1").fetchone()[0]
    c2.metric("Archived logs", archived_count)
    if not logs.empty:
        st.dataframe(logs, use_container_width=True, hide_index=True)
        st.download_button("Export active logs CSV", logs.to_csv(index=False).encode("utf-8"),
                           "ztguard_security_logs.csv", "text/csv")
        ids = logs["id"].tolist()
        selected = st.multiselect("Select log IDs to archive", ids)
        if st.button("Archive selected logs", disabled=not selected):
            with db() as con:
                con.executemany("UPDATE logs SET archived=1 WHERE id=?", [(int(x),) for x in selected])
                con.execute("INSERT INTO logs(timestamp,actor,action,details,severity) VALUES(?,?,?,?,?)",
                            (now(), admin["username"], "LOGS_ARCHIVED", f"Archived log IDs: {selected}", "WARNING"))
            st.success("Selected logs archived. Their records are retained.")
            st.rerun()
    else:
        st.info("No active logs.")
    with st.expander("Archived logs (Admin only)"):
        with db() as con:
            archived = con.execute("SELECT * FROM logs WHERE archived=1 ORDER BY id DESC").fetchall()
        st.dataframe(pd.DataFrame([dict(r) for r in archived]), use_container_width=True, hide_index=True)
        restore_ids = st.multiselect("Restore archived log IDs", [r["id"] for r in archived])
        if st.button("Restore selected logs", disabled=not restore_ids):
            with db() as con:
                con.executemany("UPDATE logs SET archived=0 WHERE id=?", [(int(x),) for x in restore_ids])
                con.execute("INSERT INTO logs(timestamp,actor,action,details,severity) VALUES(?,?,?,?,?)",
                            (now(), admin["username"], "LOGS_RESTORED", f"Restored log IDs: {restore_ids}", "INFO"))
            st.success("Logs restored.")
            st.rerun()
    with st.expander("Add an administrative note"):
        with st.form("manual_log"):
            details = st.text_area("Note")
            severity = st.selectbox("Severity", ["INFO", "WARNING", "CRITICAL"])
            add = st.form_submit_button("Add log")
        if add and details.strip():
            write_log(admin["username"], "ADMIN_NOTE", details.strip(), severity)
            st.success("Administrative note added.")
            st.rerun()
    st.caption("Logs are archived, not permanently erased, to preserve an audit trail. Automatic log records are not directly editable.")


def threat_simulation(admin):
    require_admin()
    st.title("Threat Simulation Lab")
    st.write("Run controlled scenarios to demonstrate Zero Trust access decisions. These tests do not attack external systems.")
    scenarios = {
        "External attacker — invalid credentials": ("unknown_user", "Financial Reports", "Untrusted device"),
        "Compromised employee — protected finance resource": ("employee", "Financial Reports", "Trusted device"),
        "Insider attempt — employee requests employee records": ("employee", "Employee Records", "Trusted device"),
        "Manager attempts system settings": ("manager", "System Settings", "Trusted device"),
        "Untrusted device attempts public documents": ("employee", "Public Documents", "Untrusted device"),
    }
    selected = st.selectbox("Scenario", list(scenarios))
    if st.button("Run simulation", type="primary"):
        username, resource, device = scenarios[selected]
        target = get_user(username)
        if not target:
            decision, reason = "DENIED", "Identity not found"
        elif not target["active"]:
            decision, reason = "DENIED", "Account disabled"
        elif device != "Trusted device":
            decision, reason = "DENIED", "Device trust check failed"
        elif resource not in user_permissions(target):
            decision, reason = "DENIED", "Least-privilege policy denied resource"
        else:
            decision, reason = "GRANTED", "All simulated checks passed"
        with db() as con:
            con.execute("INSERT INTO access_events(timestamp,username,resource,device,decision,reason) VALUES(?,?,?,?,?,?)",
                        (now(), username, resource, device, decision, reason))
        write_log(admin["username"], "THREAT_SIMULATION", f"{selected}: {decision} — {reason}",
                  "WARNING" if decision == "DENIED" else "INFO")
        if decision == "DENIED":
            st.success(f"Expected security control demonstrated: {decision}")
        else:
            st.warning(f"Request outcome: {decision}")
        st.write(reason)


def encryption_demo(admin):
    require_admin()
    st.title("Encryption Demonstration")
    st.write("Demonstrates symmetric encryption and decryption using Fernet (AES-based authenticated encryption).")
    fernet = get_fernet()
    with st.form("encrypt_form"):
        message = st.text_area("Sample confidential text", "Confidential enterprise information")
        submitted = st.form_submit_button("Encrypt text")
    if submitted:
        token = fernet.encrypt(message.encode()).decode()
        st.write("Encrypted token")
        st.code(token)
        try:
            st.write("Decrypted verification")
            st.code(fernet.decrypt(token.encode()).decode())
            write_log(admin["username"], "ENCRYPTION_DEMO", "Encrypted and verified sample text")
        except InvalidToken:
            st.error("Unable to verify encrypted content.")
    if not os.getenv("ZTGUARD_FERNET_KEY"):
        st.warning("Demo fallback encryption key is active. Set ZTGUARD_FERNET_KEY in .env for a private key. Do not use fallback for real data.")


def main():
    init_db()
    if "user" not in st.session_state:
        login_screen()
    else:
        # Refresh role/status from DB on every rerun to prevent stale privileges.
        fresh = get_user(st.session_state.user["username"])
        if not fresh or not fresh["active"]:
            st.session_state.pop("user", None)
            st.error("Your account is inactive. Contact an administrator.")
            st.stop()
        st.session_state.user = dict(fresh)
        dashboard()


if __name__ == "__main__":
    main()
