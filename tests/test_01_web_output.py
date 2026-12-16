"""T2: Web & Input/Output Security Testing (SQLi, XSS, CSRF, CSP/Cookies, AI Markdown)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from app import TaskFlowSecurityApp, make_jwt


class WebInputOutputSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TaskFlowSecurityApp()
        self.alice_headers = {"Authorization": f"Bearer {make_jwt('alice', 'tenant_a', 'member')}"}

    def test_sqli_search_blocks_boolean_injection(self) -> None:
        # False-positive sanity: Alice finds her own ticket normally
        ok_status, _, ok_body = self.app.handle_request("GET", "/api/tickets/search?q=Billing", self.alice_headers)
        self.assertEqual(ok_status, 200)
        self.assertEqual([i["id"] for i in ok_body["items"]], [101])

        # Injected payload must not leak Bob's ticket 102 or Tenant B's ticket 201
        status, _, body = self.app.handle_request(
            "GET", "/api/tickets/search?q=nope%25%27%20OR%20%271%27%3D%271%27%20--%20", self.alice_headers
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["items"], [])

    def test_stored_xss_comment_escapes_script_tags(self) -> None:
        headers = {**self.alice_headers, "X-CSRF-Token": "csrf-alice"}
        status, _, body = self.app.handle_request(
            "POST", "/api/comments", headers, {"ticket_id": 101, "body": "<script>alert(1)</script>"}
        )
        self.assertEqual(status, 201)
        self.assertNotIn("<script>", body["rendered_html"])
        self.assertIn("&lt;script&gt;", body["rendered_html"])

    def test_csrf_missing_token_is_denied(self) -> None:
        status, _, body = self.app.handle_request(
            "POST", "/api/comments", self.alice_headers, {"ticket_id": 101, "body": "Normal comment"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "csrf_token_invalid")

    def test_protective_csp_and_httponly_cookie_headers_present(self) -> None:
        status, headers, _ = self.app.handle_request("POST", "/api/login", {}, {"username": "alice", "password": "alice-pass-123"})
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", headers.get("Content-Security-Policy", ""))
        self.assertIn("HttpOnly", headers.get("Set-Cookie", ""))
        self.assertIn("SameSite=Strict", headers.get("Set-Cookie", ""))

    def test_ai_markdown_xss_is_escaped(self) -> None:
        status, _, body = self.app.handle_request(
            "POST", "/api/ai/render", self.alice_headers, {"markdown": "Here is help: <img src=x onerror=alert(1)>"}
        )
        self.assertEqual(status, 200)
        self.assertNotIn("<img", body["html"])
        self.assertIn("&lt;img", body["html"])


if __name__ == "__main__":
    unittest.main()
