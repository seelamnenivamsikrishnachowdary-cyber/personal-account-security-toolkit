import unittest
from unittest.mock import Mock, patch

import requests

from app import SAFE_BROWSING_ENDPOINT, create_app


class UrlCheckerTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True, "SAFE_BROWSING_API_KEY": ""})
        self.client = self.app.test_client()

    def test_homepage_is_served_with_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Strength check", response.data)
        self.assertIn("Content-Security-Policy", response.headers)

    def test_force_https_redirects_http_and_sets_hsts_for_https(self):
        secure_app = create_app({"TESTING": True, "FORCE_HTTPS": True})
        client = secure_app.test_client()
        redirect_response = client.get("/", headers={"X-Forwarded-Proto": "http"})
        self.assertEqual(redirect_response.status_code, 308)
        self.assertTrue(redirect_response.headers["Location"].startswith("https://"))
        secure_response = client.get("/", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(secure_response.status_code, 200)
        self.assertIn("Strict-Transport-Security", secure_response.headers)

    def test_rejects_missing_or_malformed_url(self):
        for body in ({}, {"url": "not a url"}, {"url": "javascript:alert(1)"}):
            with self.subTest(body=body):
                response = self.client.post("/check-url", json=body)
                self.assertEqual(response.status_code, 400)

    def test_rejects_embedded_credentials(self):
        response = self.client.post("/check-url", json={"url": "https://user:pass@example.com"})
        self.assertEqual(response.status_code, 400)

    def test_rejects_overlong_url(self):
        response = self.client.post("/check-url", json={"url": "https://example.com/" + "a" * 2048})
        self.assertEqual(response.status_code, 400)

    def test_scores_http_ip_and_typosquat_as_high_risk(self):
        for url in ("http://192.0.2.5/login", "https://paypa1.com/verify"):
            with self.subTest(url=url):
                response = self.client.post("/check-url", json={"url": url})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json["risk"], "High")

    @patch("app.requests.post")
    def test_reputation_query_uses_google_endpoint_and_never_visits_target(self, post):
        self.app.config["SAFE_BROWSING_API_KEY"] = "test-key"
        post.return_value = Mock(status_code=200, json=lambda: {"matches": []})
        response = self.client.post("/check-url", json={"url": "https://example.com/path"})
        self.assertEqual(response.status_code, 200)
        post.assert_called_once()
        self.assertEqual(post.call_args.args[0], SAFE_BROWSING_ENDPOINT)
        sent_url = post.call_args.kwargs["json"]["threatInfo"]["threatEntries"][0]["url"]
        self.assertEqual(sent_url, "https://example.com/path")

    def test_reports_reputation_unavailable_without_claiming_safe(self):
        response = self.client.post("/check-url", json={"url": "https://example.com"})
        self.assertEqual(response.json["reputation"]["status"], "not_configured")
        self.assertNotIn("Safe", response.json["risk"])

    def test_shortener_is_reported_as_medium_risk(self):
        response = self.client.post("/check-url", json={"url": "https://bit.ly/example"})
        self.assertEqual(response.json["risk"], "Medium")
        self.assertTrue(any("URL shortener" in reason for reason in response.json["reasons"]))

    @patch("app.requests.post", side_effect=requests.Timeout)
    def test_reputation_timeout_keeps_heuristic_result(self, post):
        self.app.config["SAFE_BROWSING_API_KEY"] = "test-key"
        response = self.client.post("/check-url", json={"url": "https://example.com"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["reputation"]["status"], "unavailable")
        self.assertEqual(response.json["risk"], "Low")
        post.assert_called_once()

    @patch("app.requests.post")
    def test_reputation_match_forces_high_risk(self, post):
        self.app.config["SAFE_BROWSING_API_KEY"] = "test-key"
        post.return_value = Mock(status_code=200, json=lambda: {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})
        response = self.client.post("/check-url", json={"url": "https://example.com"})
        self.assertEqual(response.json["risk"], "High")
        self.assertEqual(response.json["reputation"]["status"], "threat")


if __name__ == "__main__":
    unittest.main()
