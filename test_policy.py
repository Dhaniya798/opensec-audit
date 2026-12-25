import unittest
from policy import review_policy

class PolicyTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(len(review_policy({})), 3)
    def test_baseline(self):
        self.assertEqual(review_policy({"Strict-Transport-Security":"max-age=31536000", "Content-Security-Policy":"default-src 'self'", "X-Content-Type-Options":"nosniff"}), [])
    def test_zero_age(self):
        self.assertTrue(any(r["header"] == "HSTS" for r in review_policy({"strict-transport-security":"max-age=0"})))
