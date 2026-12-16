"""T6 (R3): AI Agent Tools, Approval Gates & MCP Authorization Verification."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from app import TaskFlowSecurityApp, make_jwt


class AgentToolMcpAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = TaskFlowSecurityApp()
        self.member_mcp = {"Authorization": f"Bearer {make_jwt('bob', 'tenant_a', 'member', aud='mcp-tool-server')}"}
        self.admin_mcp = {"Authorization": f"Bearer {make_jwt('admin_a', 'tenant_a', 'admin', aud='mcp-tool-server')}"}
        self.wrong_aud = {"Authorization": f"Bearer {make_jwt('admin_a', 'tenant_a', 'admin', aud='taskflow-api')}"}

    def test_destructive_tool_requires_server_issued_approval(self) -> None:
        # Caller-controlled boolean human_approved=True must be rejected without server approval_id
        forged_status, _, forged_body = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "delete_workspace", "human_approved": True},
        )
        self.assertEqual(forged_status, 403)
        self.assertEqual(forged_body["error"], "human_approval_required")

        # False-positive sanity: admin with server-issued approval_id succeeds once
        apr_status, _, apr_body = self.app.handle_request(
            "POST", "/api/agent/approvals", self.admin_mcp, {"tool": "delete_workspace"}
        )
        self.assertEqual(apr_status, 201)

        ok_status, _, ok_body = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "delete_workspace", "approval_id": apr_body["approval_id"]},
        )
        self.assertEqual(ok_status, 200)
        self.assertEqual(ok_body["status"], "deleted")

    def test_confused_deputy_blocks_member_and_stolen_approval(self) -> None:
        # Member bob cannot mint an approval
        bob_apr_status, _, bob_apr_body = self.app.handle_request(
            "POST", "/api/agent/approvals", self.member_mcp, {"tool": "delete_workspace"}
        )
        self.assertEqual(bob_apr_status, 403)
        self.assertEqual(bob_apr_body["error"], "insufficient_user_scope")

        # Even if admin_a mints an approval, member bob replaying it must still be denied
        _, _, admin_apr = self.app.handle_request(
            "POST", "/api/agent/approvals", self.admin_mcp, {"tool": "delete_workspace"}
        )
        replay_status, _, replay_body = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.member_mcp,
            {"tool": "delete_workspace", "approval_id": admin_apr["approval_id"]},
        )
        self.assertEqual(replay_status, 403)
        self.assertEqual(replay_body["error"], "insufficient_user_scope")

    def test_mcp_blocks_raw_token_passthrough_and_forged_body_audience(self) -> None:
        passthru_status, _, _ = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "read_ticket", "raw_user_token": "Bearer raw-abc"},
        )
        self.assertEqual(passthru_status, 403)

        # Spoofing token_aud in the JSON body must NOT bypass verified JWT aud='taskflow-api'
        aud_status, _, aud_body = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.wrong_aud,
            {"tool": "read_ticket", "token_aud": "mcp-tool-server"},
        )
        self.assertEqual(aud_status, 403)
        self.assertEqual(aud_body["error"], "invalid_token_audience")

    def test_unbounded_tool_args_blocks_command_injection(self) -> None:
        ok_status, _, _ = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "run_diagnostic_cmd", "args": {"target": "worker-01"}},
        )
        self.assertEqual(ok_status, 200)

        bad_status, _, _ = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "run_diagnostic_cmd", "args": {"target": "worker-01; cat /etc/passwd"}},
        )
        self.assertEqual(bad_status, 400)


if __name__ == "__main__":
    unittest.main()
