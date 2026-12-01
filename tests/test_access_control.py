import os
import tempfile
import unittest

# Import app module without launching Streamlit UI.
import app


class SecurityHelpersTest(unittest.TestCase):
    def test_password_hash_and_verify(self):
        salt, digest = app.hash_password("StrongPass123")
        self.assertTrue(app.verify_password("StrongPass123", salt, digest))
        self.assertFalse(app.verify_password("WrongPass123", salt, digest))

    def test_password_salts_are_unique(self):
        salt1, hash1 = app.hash_password("StrongPass123")
        salt2, hash2 = app.hash_password("StrongPass123")
        self.assertNotEqual(salt1, salt2)
        self.assertNotEqual(hash1, hash2)

    def test_default_role_policies(self):
        self.assertIn("Public Documents", app.DEFAULT_PERMISSIONS["Employee"])
        self.assertNotIn("Financial Reports", app.DEFAULT_PERMISSIONS["Employee"])
        self.assertIn("Financial Reports", app.DEFAULT_PERMISSIONS["Manager"])
        self.assertNotIn("System Settings", app.DEFAULT_PERMISSIONS["Manager"])
        self.assertEqual(app.DEFAULT_PERMISSIONS["Admin"], app.RESOURCES)


if __name__ == "__main__":
    unittest.main()
