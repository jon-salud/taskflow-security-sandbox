"""T3 (R3): Four-Step Access Control Testing (AuthN, Role Permissions, Object Ownership, Tenant Isolation)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from app import TaskFlowSecurityApp, make_jwt


class FourStepAccessControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TaskFlowSecurityApp()
        self.alice = {"Authorization": f"Bearer {make_jwt('alice', 'tenant_a', 'member')}"}
        self.bob = {"Authorization": f"Bearer {make_jwt('bob', 'tenant_a', 'member')}"}
        self.admin_a = {"Authorization": f"Bearer {make_jwt('admin_a', 'tenant_a', 'admin')}"}

    def test_step1_rejects_unsigned_alg_none_jwt(self) -> None:
        forged = make_jwt("admin_a", "tenant_a", "admin", alg="none")
        status, _, body = self.app.handle_request("GET", "/api/tickets/101", {"Authorization": f"Bearer {forged}"})
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "authentication_required")

    def test_step2_role_permissions_blocks_bfla_and_mass_assignment(self) -> None:
        # Sanity: admin_a can export tenant_a tickets
        ok_status, _, _ = self.app.handle_request("GET", "/api/admin/export", self.admin_a)
        self.assertEqual(ok_status, 200)

        # Negative BFLA: member bob cannot export
        status, _, _ = self.app.handle_request("GET", "/api/admin/export", self.bob)
        self.assertEqual(status, 403)

        # Negative Mass Assignment: bob cannot elevate role via PATCH /api/profile
        patch_status, _, _ = self.app.handle_request("PATCH", "/api/profile", self.bob, {"role": "admin"})
        self.assertEqual(patch_status, 403)

    def test_step3_object_ownership_alice_vs_bob_ticket_101(self) -> None:
        # Sanity (false-positive check): Alice owns ticket 101 and gets 200 OK
        alice_status, _, alice_body = self.app.handle_request("GET", "/api/tickets/101", self.alice)
        self.assertEqual(alice_status, 200)
        self.assertEqual(alice_body["ticket"]["owner"], "alice")

        # Negative BOLA test: Bob does not own ticket 101 and must be denied with zero leak
        bob_status, _, bob_body = self.app.handle_request("GET", "/api/tickets/101", self.bob)
        self.assertIn(bob_status, (403, 404))
        self.assertNotIn("ticket", bob_body)
        self.assertNotIn("Billing webhook", str(bob_body))

    def test_step4_tenant_isolation_blocks_cross_tenant_attachment(self) -> None:
        status, _, body = self.app.handle_request("GET", "/api/attachments/att_201", self.alice)
        self.assertEqual(status, 403)
        self.assertNotIn("attachment", body)
        self.assertNotIn("salary ledger", str(body))


if __name__ == "__main__":
    unittest.main()
