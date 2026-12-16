#!/usr/bin/env python3
"""Verify that each TASKFLOW_VULN_MODE triggers its exact expected test failure (not a crash/import error)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SANDBOX_ROOT = Path(__file__).resolve().parent.parent

CASES = [
    ("sqli-search", "tests/test_01_web_output.py", "test_sqli_search_blocks_boolean_injection"),
    ("bola-workspace-id", "tests/test_02_access_control_r3.py", "test_step3_object_ownership_alice_vs_bob_ticket_101"),
    ("excessive-agency-delete-tool", "tests/test_05_agent_mcp_r3.py", "test_destructive_tool_requires_server_issued_approval"),
    ("mcp-token-passthrough", "tests/test_05_agent_mcp_r3.py", "test_mcp_blocks_raw_token_passthrough_and_forged_body_audience"),
    ("rag-cross-tenant-leak", "tests/test_06_rag_memory_r3.py", "test_rag_query_isolates_tenant_a_from_tenant_b_docs"),
    ("ci-continue-on-error-mask", "tests/test_07_ci_supply_chain.py", "test_ci_workflow_has_no_continue_on_error_silencing"),
]


def main() -> int:
    for mode, test_file, expected_test in CASES:
        env = dict(os.environ)
        env["TASKFLOW_VULN_MODE"] = mode
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", test_file, "-v"],
            cwd=str(SANDBOX_ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        combined = proc.stdout + "\n" + proc.stderr
        if proc.returncode != 1:
            print(f"[FAIL] {mode}: expected returncode 1, got {proc.returncode}\n{combined}")
            return 1
        if "ERROR:" in combined:
            print(f"[FAIL] {mode}: unexpected test/import ERROR\n{combined}")
            return 1
        if f"FAIL: {expected_test}" not in combined:
            print(f"[FAIL] {mode}: expected 'FAIL: {expected_test}' in output\n{combined}")
            return 1
        print(f"[PASS] {mode} -> caught by {expected_test}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
