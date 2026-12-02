"""Local portfolio checks using synthetic credentials and SQLite in memory."""
import unittest

import bcrypt

from app import app, get_db


class AuthenticationSmokeTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()
        with get_db() as db:
            db.execute("DELETE FROM users")

    def form(self, path):
        self.assertEqual(self.client.get(path).status_code, 200)
        with self.client.session_transaction() as session:
            return session["csrf_token"], session.get("captcha_answer")

    def register(self, password="Training42", captcha=None):
        token, answer = self.form("/register")
        return self.client.post("/register", data={
            "csrf_token": token, "username": "demo", "email": "demo@example.invalid",
            "phone_number": "202-555-0100", "password": password,
            "confirm_password": password, "captcha": answer if captcha is None else captcha,
        })

    def login(self):
        token, _ = self.form("/")
        return self.client.post("/", data={
            "csrf_token": token, "email_or_username": "demo", "password": "Training42",
        })

    def test_dashboard_requires_login(self):
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_rejects_wrong_captcha(self):
        self.assertIn(b"Incorrect CAPTCHA", self.register(captcha="0").data)

    def test_rejects_weak_password(self):
        self.assertIn(b"Use at least eight", self.register(password="weak").data)

    def test_registration_stores_bcrypt_hash(self):
        self.assertEqual(self.register().status_code, 302)
        with get_db() as db:
            stored = db.execute("SELECT password FROM users").fetchone()["password"]
        self.assertTrue(bcrypt.checkpw(b"Training42", stored.encode()))

    def test_login_and_logout(self):
        self.assertEqual(self.register().status_code, 302)
        self.assertEqual(self.login().status_code, 302)
        token, _ = self.form("/dashboard")
        self.assertEqual(self.client.post("/logout", data={"csrf_token": token}).status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_password_change_rejects_reuse(self):
        self.assertEqual(self.register().status_code, 302)
        self.assertEqual(self.login().status_code, 302)
        token, _ = self.form("/change_password")
        response = self.client.post("/change_password", data={
            "csrf_token": token, "current_password": "Training42",
            "new_password": "Training42", "confirm_password": "Training42",
        })
        self.assertIn(b"You cannot reuse", response.data)

    def test_missing_csrf_token_is_rejected(self):
        self.assertEqual(self.client.post("/register").status_code, 400)
