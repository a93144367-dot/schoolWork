import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
for folder in ("src/core", "src/server", "src"):
    sys.path.insert(0, str(PROJECT_ROOT / folder))

from database_manager import DatabaseManager
from key_manager import KeyManager
from server_kms import Server
from validation import parse_user_list, validate_password, validate_username


class CoreWorkflowTests(unittest.TestCase):
    def make_server(self):
        server = Server.__new__(Server)
        server.key_manager = KeyManager()
        server.key_manager.generate_rsa_keys()
        return server

    def make_db(self):
        tmp = tempfile.TemporaryDirectory()
        db_path = os.path.join(tmp.name, "kms_database.db")
        db = DatabaseManager(db_path)
        self.addCleanup(tmp.cleanup)
        self.addCleanup(db.close)
        return db, db_path

    def test_empty_database_creates_all_required_tables(self):
        db, db_path = self.make_db()
        self.assertTrue(os.path.exists(db_path))

        db.cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in db.cursor.fetchall()}
        self.assertTrue({"users", "keys", "login_logs", "share_logs", "file_logs"}.issubset(tables))

    def test_registration_login_and_canonical_user_lookup(self):
        server = self.make_server()
        db, _ = self.make_db()

        weak = server._handle_register("Ariel|abc".encode("utf-8"), db)
        self.assertNotIn(b"successful", weak)

        ok = server._handle_register("Ariel|Password1".encode("utf-8"), db)
        self.assertIn(b"successful", ok)

        login = server._handle_login("ariel|Password1".encode("utf-8"), db, "127.0.0.1")
        self.assertEqual(login.decode("utf-8"), "1|Ariel")

        exists = server._handle_check_user("ARIEL".encode("utf-8"), db)
        self.assertEqual(exists.decode("utf-8"), "EXISTS|Ariel")

        fail = server._handle_login("Ariel|wrong".encode("utf-8"), db, "127.0.0.1")
        self.assertEqual(fail, b"Invalid credentials.")

        db.cursor.execute("SELECT COUNT(*) FROM login_logs")
        self.assertEqual(db.cursor.fetchone()[0], 2)

    def test_key_save_and_embedded_key_decrypt(self):
        server = self.make_server()
        db, _ = self.make_db()
        server._handle_register("Ariel|Password1".encode("utf-8"), db)

        aes_key = KeyManager.generate_aes_key()
        encrypted_aes = KeyManager.encrypt_with_rsa(aes_key, server._handle_get_public_key())
        save_resp = server._handle_save_key(b"1|demo.txt.enc|" + encrypted_aes, db)
        self.assertEqual(save_resp, b"Key saved successfully.")

        returned_key = server._handle_get_key(b"EMBEDDED|" + encrypted_aes, db)
        self.assertEqual(returned_key, aes_key)

        db.cursor.execute("SELECT file_name FROM keys")
        self.assertEqual(db.cursor.fetchone()[0], "demo.txt.enc")

    def test_persistent_rsa_key_loads_same_public_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "server_private_key.pem")
            first = KeyManager()
            first.load_or_create_rsa_keys(key_path)
            first_public = first.get_public_key_pem()

            second = KeyManager()
            second.load_or_create_rsa_keys(key_path)
            self.assertEqual(second.get_public_key_pem(), first_public)

    def test_validation_helpers(self):
        self.assertTrue(validate_username("User_123")[0])
        self.assertFalse(validate_username("ab")[0])
        self.assertTrue(validate_password("Password1")[0])
        self.assertFalse(validate_password("password")[0])
        self.assertEqual(parse_user_list("Ariel, yoni;Ariel\nDana"), ["Ariel", "yoni", "Dana"])


if __name__ == "__main__":
    unittest.main()
