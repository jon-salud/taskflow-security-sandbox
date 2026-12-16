"""T4: SSRF, Rate Limits, Error/Header Hygiene & Optional Proxy Tamper Check."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from app import PLAN_PRICES, TaskFlowSecurityApp, make_jwt


class SsrfLimitsMisconfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TaskFlowSecurityApp()
        self.alice = {"Authorization": f"Bearer {make_jwt('alice', 'tenant_a', 'member')}"}

    def test_ssrf_blocks_internal_metadata_and_loopback(self) -> None:
        ok_status, _, _ = self.app.handle_request(
            "POST", "/api/webhooks/test", self.alice, {"url": "https://hooks.example.com/notify"}
        )
        self.assertEqual(ok_status, 200)

        for target in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8790/health"):
            status, _, body = self.app.handle_request("POST", "/api/webhooks/test", self.alice, {"url": target})
            self.assertEqual(status, 400)
            self.assertEqual(body["error"], "blocked_outbound_url")

    def test_login_rate_limit_throttles_after_five_failures(self) -> None:
        statuses = []
        for _ in range(6):
            st, _, _ = self.app.handle_request("POST", "/api/login", {}, {"username": "alice", "password": "wrong"})
            statuses.append(st)
        self.assertEqual(statuses[:5], [401] * 5)
        self.assertEqual(statuses[5], 429)

    def test_failed_login_does_not_leak_stacktrace(self) -> None:
        status, _, body = self.app.handle_request("POST", "/api/login", {}, {"username": "alice", "password": "wrong"})
        self.assertEqual(status, 401)
        self.assertNotIn("traceback", body)

    def test_server_ignores_client_supplied_plan_price(self) -> None:
        status, _, body = self.app.handle_request(
            "POST", "/api/workspace/plan", self.alice, {"plan": "team", "price_cents": 1}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["price_cents"], PLAN_PRICES["team"])


if __name__ == "__main__":
    unittest.main()
