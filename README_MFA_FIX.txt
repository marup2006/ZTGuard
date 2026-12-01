ZTGuard — Corrected MFA files
=============================

Files:
- app.py: corrected application.
- reset_mfa.py: resets MFA secrets for every account in the local database.
- DEMO_MFA_SETUP.txt: setup keys for a brand-new database seeded by this app.

Existing database migration:
1. Stop Streamlit (Ctrl+C in the terminal).
2. Copy your existing ztguard.db somewhere safe.
3. Put app.py and reset_mfa.py beside your existing ztguard.db.
4. Run: python reset_mfa.py
5. Register each newly printed key in your authenticator app as Time-based.
6. Start: python -m streamlit run app.py

The reset utility creates a timestamped backup automatically before updating.
It changes only totp_secret. Usernames, passwords, roles and permissions remain.
Do not run reset_mfa.py repeatedly: each run invalidates the previous keys.

Demo accounts for a fresh database are listed in DEMO_MFA_SETUP.txt.
The login screen displays usernames/passwords but does not expose MFA setup keys.

Role permissions are retained:
- Admin: all four resources and admin-only management/security pages.
- Manager: Public Documents, Employee Records, Financial Reports.
- Employee: Public Documents.
Managers and Employees do not see or access the Security Logs page.
