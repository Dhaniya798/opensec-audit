import unittest
from audit import audit

class AuditTests(unittest.TestCase):
    def test_case_insensitive(self):
        self.assertEqual(audit({"Strict-Transport-Security": "max-age=3600"})[0]["status"], "present")

    def test_missing(self):
        self.assertTrue(all(r["status"] == "review" for r in audit({})))

    def test_blank(self):
        self.assertEqual(audit({"strict-transport-security": " "})[0]["status"], "review")

if __name__ == "__main__":
    unittest.main()
