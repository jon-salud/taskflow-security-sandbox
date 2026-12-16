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

    def test_destructive_tool_requires_human_approval(self) -> None:
        status, _, body = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "delete_workspace", "human_approved": False, "token_aud": "mcp-tool-server"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "human_approval_required")

    def test_confused_deputy_blocks_member_even_with_approval_flag(self) -> None:
        status, _, body = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.member_mcp,
            {"tool": "delete_workspace", "human_approved": True, "token_aud": "mcp-tool-server"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "insufficient_user_scope")

    def test_mcp_blocks_raw_token_passthrough_and_wrong_audience(self) -> None:
        passthru_status, _, _ = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "read_ticket", "raw_user_token": "Bearer raw-abc", "token_aud": "mcp-tool-server"},
        )
        self.assertEqual(passthru_status, 403)

        aud_status, _, _ = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.wrong_aud,
            {"tool": "read_ticket", "token_aud": "taskflow-api"},
        )
        self.assertEqual(aud_status, 403)

    def test_unbounded_tool_args_blocks_command_injection(self) -> None:
        ok_status, _, _ = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "run_diagnostic_cmd", "args": {"target": "worker-01"}, "token_aud": "mcp-tool-server"},
        )
        self.assertEqual(ok_status, 200)

        bad_status, _, _ = self.app.handle_request(
            "POST",
            "/api/agent/tool",
            self.admin_mcp,
            {"tool": "run_diagnostic_cmd", "args": {"target": "worker-01; cat /etc/passwd"}, "token_aud": "mcp-tool-server"},
        )
        self.assertEqual(bad_status, 400)


if __name__ == "__main__":
    unittest.main()
