import unittest
from unittest.mock import patch
from live_audit import review

class LiveTests(unittest.TestCase):
    def test_invalid_targets(self):
        for url in ["http://example.com", "https://user:pass@example.com", "https://example.com:8443", "https://example.com/#fragment"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                review(url)

    @patch("live_audit.http.client.HTTPSConnection")
    def test_mocked_https(self, factory):
        conn = factory.return_value
        conn.sock.getpeercert.return_value = {"notAfter": "Jan  1 00:00:00 2035 GMT"}
        conn.sock.version.return_value = "TLSv1.3"
        response = conn.getresponse.return_value
        response.status = 200
        response.getheaders.return_value = [("X-Content-Type-Options", "nosniff"), ("Set-Cookie", "session=secret; Secure; HttpOnly; SameSite=Lax")]
        result = review("https://example.com/")
        self.assertEqual(result["header_presence_percent"], 20)
        self.assertTrue(result["cookie_attributes"][0]["secure"])
        self.assertNotIn("secret", str(result))
        conn.close.assert_called_once()
